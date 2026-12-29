//! Casbin models as pg_casbin supports them: read from casbin-rs's [`casbin::DefaultModel`],
//! compiled to SQL over per-model rule tables and the tables derived from them (see [`crate::ddl`],
//! [`crate::roles`] and [`crate::matcher`]), and managed by pgcasbin.create_model/drop_model, which
//! run as role pgcasbin_owner for role pgcasbin_admin.

mod alter;
mod cache;
mod directives;
mod lifecycle;

use crate::matcher::{self, AllowedQuery, Check, FieldSet, Unescape};
pub use cache::{model_relid_and_owner, register_relcache_callback};
use casbin::Model as _;
use directives::{Directive, Directives, parse_directives};
use itertools::{Either, Itertools};
pub(crate) use lifecycle::update_model_relations;
use pgrx::datum::DatumWithOid;
use pgrx::prelude::*;
use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::num::NonZeroU8;
use std::ops;
use std::rc::Rc;

/// Fields per rule at most, as Casbin's SQL adapters and the pgcasbin.rule view have columns
/// v0..v5.
pub const MAX_RULE_COLUMNS: usize = 6;

/// Role links followed at most when a model does not set max_hierarchy_level, as in casbin-go.
const DEFAULT_MAX_HIERARCHY_LEVEL: i32 = 10;
/// Definitions per section at most, as many as a [`Key`] numbers.
const MAX_DEFINITIONS: usize = u8::MAX as usize;
/// Fields per request definition at most, as a [`Token`] holds their positions in a u8.
const MAX_REQUEST_FIELDS: usize = u8::MAX as usize;

/// Why a model config, with its options, cannot be compiled.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("{0}")]
    Casbin(#[from] casbin::Error),
    #[error("missing definition \"{0}\"")]
    MissingDefinition(String),
    #[error("section {0} has more than {MAX_DEFINITIONS} definitions")]
    TooManyDefinitions(String),
    #[error(
        "request definition {name} has {count} fields, at most {MAX_REQUEST_FIELDS} are supported"
    )]
    TooManyRequestFields { name: String, count: usize },
    #[error("policy definition {name} has {count} fields, at most {max} are supported", max = MAX_RULE_COLUMNS)]
    TooManyPolicyFields { name: String, count: usize },
    #[error("policy definition {name} has field \"{field}\" twice")]
    DuplicatePolicyField { name: String, field: String },
    #[error("policy definition {name} has field \"id\", the column of insertion order")]
    ReservedPolicyField { name: String },
    #[error("unknown pg_casbin directive: {0}")]
    UnknownDirective(String),
    #[error("{0} must follow {follows}: {1}", follows = .0.follows())]
    MisplacedDirective(Directive, String),
    #[error("{0} given twice for {1}")]
    DuplicateDirective(Directive, String),
    #[error("{0} follows {1}, which Casbin does not load")]
    DirectiveOfUnloadedDefinition(Directive, String),
    #[error("unknown {kind} {name} of {role}; supported: {supported}")]
    UnknownRoleFlag {
        kind: &'static str,
        supported: &'static str,
        role: String,
        name: String,
    },
    #[error(
        "hint of {request} must be req(..) per query shape, separated by commas, each with const or var for every one of its {field_count} fields: {hint}"
    )]
    InvalidRequestHint {
        request: String,
        field_count: usize,
        hint: String,
    },
    #[error("hint deep of {0} needs {constraints} tree", constraints = Directive::Constraints)]
    DeepWithoutTree(String),
    #[error("role definition {name} \"{value}\" is not supported")]
    UnsupportedRoleDefinition { name: String, value: String },
    #[error("policy effect {0} is not supported")]
    UnsupportedEffect(String),
    #[error(
        "matcher {matcher} reads fields of {first} and {second}, which no enforce context binds together"
    )]
    UnbindableMatcher {
        matcher: String,
        first: String,
        second: String,
    },
    #[error("matcher {matcher} reads {field}, which only orders rules")]
    PriorityInMatcher { matcher: String, field: String },
    #[error("subjectPriority requires role definition g")]
    SubjectPriorityWithoutRoles,
    #[error("max_hierarchy_level must be at least 1")]
    MaxHierarchyLevel,
    #[error("role_domain_wildcard requires a role definition with a domain")]
    WildcardWithoutDomain,
    #[error(transparent)]
    Matcher(#[from] matcher::Error),
}

/// A Casbin model config compiled to SQL, with the options of pgcasbin.create_model.
///
/// ```text
/// [request_definition]
/// r = sub, obj, act
/// [policy_definition]
/// p = sub, obj, act
/// [role_definition]
/// g = _, _
/// g2 = _, _, _
/// [policy_effect]
/// e = some(where (p.eft == allow))
/// [matchers]
/// m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
/// ```
///
/// Each section may hold several definitions, keyed `p`, `p2`, `p3`, ... (see [`Key`]). An enforce
/// [`Context`] picks one r, p, e and m.
pub struct Model {
    // Config sections, in order r, p, g, e, m.
    /// Request definitions' field names, by key.
    ///
    /// `r = sub, obj, act` gives `[["sub", "obj", "act"]]`.
    pub requests: Vec<Vec<String>>,
    /// Policy definitions' fields, by key.
    ///
    /// `p = sub, obj, eft` gives `[[Other("sub"), Other("obj"), Eft]]`.
    pub policies: Vec<Vec<Field>>,
    /// Role definitions, by key.
    ///
    /// `g = _, _` and `g2 = _, _, _` give `[Grouping, GroupingWithDomain]`.
    roles: Vec<RoleDefinition>,
    /// Policy effects, by key.
    ///
    /// `e = some(where (p.eft == allow))` gives `[Allow]`.
    pub effects: Vec<Effect>,
    /// Matchers, by key, with the SQL compiled for them.
    pub matchers: Vec<Matcher>,

    // Options passed to pgcasbin.create_model.
    /// The model's name, part of its table names, as in `pgcasbin.rule_{name}__p`.
    pub name: String,
    /// Role links followed at most.
    pub max_hierarchy_level: i32,
    /// The domain whose role links apply in every domain, such as `*`.
    role_domain_wildcard: Option<String>,

    /// Column definitions a rule table has besides its fields, from `#[pg_casbin.extra_columns]`
    /// lines (see [`parse_directives`]).
    ///
    /// `{p: "product text not null"}` adds column product to `pgcasbin.rule_{name}__p`.
    pub extra_columns: HashMap<PType, String>,
    /// The constraints and hints of role definitions that have any (see [`parse_directives`]).
    role_flags: BTreeMap<Key<'g'>, RoleFlags>,
    /// The shapes of the queries checking a request definition, where hinted (see
    /// [`parse_directives`]): the request fields that vary per row of each, the others being
    /// constant in a statement.
    ///
    /// `req(const, var, const)` after `r = sub, obj, act` gives `{r: [{obj}]}`.
    pub(crate) request_shapes: BTreeMap<Key<'r'>, Vec<FieldSet>>,

    // Per-backend state, not stored in pgcasbin.model.
    /// The statements kept prepared, each on first use.
    prepared: Memo<Prepared, Rc<spi::OwnedPreparedStatement>>,
    /// Closure maintenance statements (see [`crate::roles`]), prepared on first use if
    /// `pgcasbin.cache_ivm_plans`.
    ivm_plans: Memo<crate::roles::IvmPlanKey, Rc<crate::roles::IvmPlan>>,
    /// `reflexive_columns` of each role definition, found on first use.
    reflexive_columns: OnceCell<HashMap<Key<'g'>, Vec<(Key<'p'>, usize)>>>,
}

/// A definition's key in section `SECTION`, numbered from 1 as Casbin loads them.
///
/// `Key::<'p'>::new(2)` is `p2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key<const SECTION: char>(NonZeroU8);

impl<const SECTION: char> Key<SECTION> {
    pub const fn new(n: u8) -> Self {
        Key(NonZeroU8::new(n).expect("keys are numbered from 1"))
    }

    /// `SECTION`, `SECTION2`, ..., as many as a section may hold.
    pub fn all() -> impl Iterator<Item = Self> {
        (1..=u8::MAX).map(Self::new)
    }

    fn offset(self) -> usize {
        usize::from(self.0.get() - 1)
    }
}

/// A section's definitions by key: `policies[Key::<'p'>::new(2)]` is `p2`'s.
impl<T, const SECTION: char> ops::Index<Key<SECTION>> for Vec<T> {
    type Output = T;

    fn index(&self, key: Key<SECTION>) -> &T {
        &self[key.offset()]
    }
}

impl<const SECTION: char> Default for Key<SECTION> {
    fn default() -> Self {
        Self::new(1)
    }
}

/// `p`, `p2`, `p3`, ...
impl<const SECTION: char> fmt::Display for Key<SECTION> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.get() {
            1 => write!(f, "{SECTION}"),
            n => write!(f, "{SECTION}{n}"),
        }
    }
}

/// Parses `p`, `p2`, ..., but not `p1`, which Casbin never loads.
impl<const SECTION: char> std::str::FromStr for Key<SECTION> {
    type Err = ();

    fn from_str(key: &str) -> Result<Self, ()> {
        match key.strip_prefix(SECTION).ok_or(())? {
            "" => Ok(Self::default()),
            n => n
                .parse::<u8>()
                .ok()
                .filter(|&i| i >= 2 && !n.starts_with(['0', '+']))
                .map(Self::new)
                .ok_or(()),
        }
    }
}

/// A rule type, Casbin's `ptype`: the key of a policy or role definition, whose rules a rule table
/// holds.
///
/// `PType::G(Key::new(2))` is `g2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PType {
    P(Key<'p'>),
    G(Key<'g'>),
}

impl From<Key<'p'>> for PType {
    fn from(p: Key<'p'>) -> Self {
        PType::P(p)
    }
}

impl From<Key<'g'>> for PType {
    fn from(g: Key<'g'>) -> Self {
        PType::G(g)
    }
}

/// `p2`, `g`, ...
impl fmt::Display for PType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PType::P(p) => p.fmt(f),
            PType::G(g) => g.fmt(f),
        }
    }
}

impl std::str::FromStr for PType {
    type Err = ();

    fn from_str(ptype: &str) -> Result<Self, ()> {
        ptype
            .parse()
            .map(PType::P)
            .or_else(|()| ptype.parse().map(PType::G))
    }
}

/// The definitions one enforce() call uses, like Casbin's `EnforceContext`.
///
/// `r2, p, e, m2` is `Context { r: r2, p, e, m: m2 }`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Context {
    pub r: Key<'r'>,
    pub p: Key<'p'>,
    pub e: Key<'e'>,
    pub m: Key<'m'>,
}

/// A statement a model keeps prepared.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Prepared {
    /// The decision query of a context.
    Decision(Context),
    /// The has_link query of a role definition.
    HasLink(Key<'g'>),
}

/// `r2, p, e, m2`
impl fmt::Display for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Context { r, p, e, m } = self;
        write!(f, "{r}, {p}, {e}, {m}")
    }
}

/// A policy field, by name. Casbin gives some names a meaning.
#[derive(Clone, Debug, PartialEq, Eq, strum::EnumString, strum::Display, strum::AsRefStr)]
#[strum(serialize_all = "lowercase")]
pub enum Field {
    /// `eft`, the rule's effect, `allow` or `deny`.
    Eft,
    /// `priority`, a bigint that orders rules for the priority effects, lowest first.
    Priority,
    /// `dom`, the domain in which subjectPriority ranks the rule's subject.
    Dom,
    #[strum(default, transparent)]
    Other(String),
}

impl Field {
    /// The priority of a rule that gives none, after every other: the largest bigint.
    pub const LAST_PRIORITY: &str = "9223372036854775807";
}

/// A matcher variable naming a request or policy field, by definition and position.
///
/// `p2_obj` with `p2 = sub, obj` is `Token::P(p2, 1)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Token {
    R(Key<'r'>, u8),
    P(Key<'p'>, u8),
}

/// `g` section value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, strum::Display)]
pub enum RoleDefinition {
    /// `g = _, _`. (member, role).
    #[strum(to_string = "_, _")]
    Grouping,
    /// `g = _, _, _`. (member, role, dom).
    #[strum(to_string = "_, _, _")]
    GroupingWithDomain,
}

bitflags::bitflags! {
    /// What `#[pg_casbin.constraints]` and `#[pg_casbin.hints]` lines declare of a role definition,
    /// each named in lower case.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct RoleFlags: u8 {
        /// Constraint `tree`: a member has at most one role per domain, links never form a cycle,
        /// and none is in the wildcard domain.
        const TREE = 1;
        /// Hint `leafy`: most nodes are members only, never roles, so the closure keeps rows of
        /// roles only (see [`crate::roles`]).
        const LEAFY = 1 << 1;
        /// Hint `deep`, of a tree: each node's path to the root is kept, one row per node, in
        /// place of a closure row per role (see [`crate::roles`]).
        const DEEP = 1 << 2;
    }
}

impl RoleDefinition {
    pub const fn has_domain(self) -> bool {
        matches!(self, RoleDefinition::GroupingWithDomain)
    }

    pub const fn fields(self) -> &'static [&'static str] {
        match self {
            RoleDefinition::Grouping => &["member", "role"],
            RoleDefinition::GroupingWithDomain => &["member", "role", "dom"],
        }
    }
}

/// Parses a role definition's value, such as `_, _`. The caller names the definition in errors.
impl std::str::FromStr for RoleDefinition {
    type Err = ();

    fn from_str(value: &str) -> Result<RoleDefinition, ()> {
        // At most three `_`s, so four parts are enough.
        let parts = value.split(',').map(str::trim).take(4);
        match parts.clone().all(|part| part == "_").then(|| parts.count()) {
            Some(2) => Ok(RoleDefinition::Grouping),
            Some(3) => Ok(RoleDefinition::GroupingWithDomain),
            _ => Err(()),
        }
    }
}

/// `e` section value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, strum::EnumString, strum::Display)]
pub enum Effect {
    #[strum(to_string = "some(where (p.eft == allow))")]
    Allow,
    #[strum(to_string = "some(where (p.eft == allow)) && !some(where (p.eft == deny))")]
    AllowAndNotDeny,
    #[strum(to_string = "priority(p.eft) || deny")]
    Priority,
    #[strum(to_string = "!some(where (p.eft == deny))")]
    DenyOverride,
    #[strum(to_string = "subjectPriority(p.eft) || deny")]
    SubjectPriority,
}

/// A compiled `m` section matcher.
///
/// A matcher can read fields of at most one `r` and one `p` definition.
///
/// `m = g(r.sub, p.sub) && r.obj == p.obj` gives `Matcher { expr: "g(r_sub, p_sub) && r_obj ==
/// p_obj", r: Some(r), p: Some(p), .. }`.
pub struct Matcher {
    /// The expression as casbin-rs escapes it.
    pub expr: String,
    /// `expr` parsed.
    pub root: matcher::Parsed,
    /// The request definition whose fields it reads, which an enforce context must name.
    pub r: Option<Key<'r'>>,
    /// The policy definition whose fields it reads, which an enforce context must name.
    pub p: Option<Key<'p'>>,
    /// [`Model::compile_decision_query`] by effect and the policy definition whose rules it reads
    /// (see [`Matcher::rules`]), compiled on first use; enforce() runs them.
    decision_queries: Memo<(Effect, Option<Key<'p'>>), Rc<str>>,
    /// [`Model::compile_allowed_query`] by effect, the policy definition whose rules it reads and
    /// the key and nonempty fields, compiled on first use; the planner hook inlines them.
    allowed_queries: Memo<(Effect, Option<Key<'p'>>, Check), AllowedQuery>,
}

/// Per-backend values computed on first use, by key.
struct Memo<K, V>(RefCell<HashMap<K, V>>);

impl<K, V> Default for Memo<K, V> {
    fn default() -> Self {
        Self(RefCell::default())
    }
}

impl<K: Eq + std::hash::Hash, V: Clone> Memo<K, V> {
    /// The value of `key` kept by an earlier call unless `stale`, or else the one `compute`
    /// returns, which runs with no borrow held so it may use the memo again; `stale` runs with the
    /// memo borrowed.
    fn get_or_try_insert_with<E>(
        &self,
        key: K,
        stale: impl FnOnce(&V) -> bool,
        compute: impl FnOnce() -> Result<V, E>,
    ) -> Result<V, E> {
        if let Some(value) = self.0.borrow().get(&key).filter(|value| !stale(value)) {
            return Ok(value.clone());
        }
        let value = compute()?;
        self.0.borrow_mut().insert(key, value.clone());
        Ok(value)
    }
}

impl Matcher {
    /// The policy definition whose rules the matcher is evaluated against in a context with
    /// policy definition `p`: casbin-go evaluates it once against an empty rule (None) unless it
    /// mentions `p_` (`p2_`, ...).
    pub fn rules(&self, p: Key<'p'>) -> Option<Key<'p'>> {
        self.expr.contains(&format!("{p}_")).then_some(p)
    }
}

impl Model {
    /// Parses a Casbin model config and compiles it.
    fn try_new(
        name: &str,
        conf: &str,
        max_hierarchy_level: i32,
        role_domain_wildcard: Option<&str>,
    ) -> Result<Model, Error> {
        if max_hierarchy_level < 1 {
            return Err(Error::MaxHierarchyLevel);
        }
        let casbin_model = pollster::block_on(casbin::DefaultModel::from_str(conf))?;
        let sections = casbin_model.get_model();
        if let Some(section) = sections
            .iter()
            .find_map(|(section, d)| (d.len() > MAX_DEFINITIONS).then_some(section))
        {
            return Err(Error::TooManyDefinitions(section.clone()));
        }
        let value = |key: &str| Some(sections.get(&key[..1])?.get(key)?.value.as_str());
        // The values of definitions `SECTION`, `SECTION2`, ...: casbin-rs loads them until the
        // first missing number.
        fn definitions<'a, const SECTION: char>(
            value: impl Fn(&str) -> Option<&'a str>,
        ) -> impl Iterator<Item = (Key<SECTION>, &'a str)> {
            Key::all().map_while(move |k| Some((k, value(&k.to_string())?)))
        }
        // Like Casbin, a model needs r, p, e and m; numbered ones are optional.
        fn required<'a, const SECTION: char>(
            value: impl Fn(&str) -> Option<&'a str>,
        ) -> Result<impl Iterator<Item = (Key<SECTION>, &'a str)>, Error> {
            let mut found = definitions(value).peekable();
            found
                .peek()
                .is_some()
                .then_some(found)
                .ok_or_else(|| Error::MissingDefinition(SECTION.to_string()))
        }
        fn field_names(value: &str) -> impl Iterator<Item = &str> {
            value.split(',').map(str::trim)
        }

        let requests = required::<'r'>(value)?
            .map(|(r, value)| {
                let fields: Vec<String> = field_names(value).map(str::to_owned).collect();
                if fields.len() > MAX_REQUEST_FIELDS {
                    return Err(Error::TooManyRequestFields {
                        name: r.to_string(),
                        count: fields.len(),
                    });
                }
                Ok(fields)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let policies = required::<'p'>(value)?
            .map(|(p, value)| {
                let name = p.to_string();
                let fields: Vec<&str> = field_names(value).collect();
                if fields.len() > MAX_RULE_COLUMNS {
                    return Err(Error::TooManyPolicyFields {
                        name,
                        count: fields.len(),
                    });
                }
                if let Some(field) = fields.iter().duplicates().next() {
                    let field = (*field).to_owned();
                    return Err(Error::DuplicatePolicyField { name, field });
                }
                if fields.contains(&"id") {
                    return Err(Error::ReservedPolicyField { name });
                }
                Ok(fields.into_iter().map(Field::from).collect())
            })
            .collect::<Result<Vec<_>, _>>()?;

        let roles = definitions::<'g'>(value)
            .map(|(g, value)| {
                value
                    .parse::<RoleDefinition>()
                    .map_err(|()| Error::UnsupportedRoleDefinition {
                        name: g.to_string(),
                        value: value.to_owned(),
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let effects = required::<'e'>(value)?
            .map(|(_, value)| {
                let e = value.trim().to_unescaped();
                e.parse::<Effect>().map_err(|_| Error::UnsupportedEffect(e))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if effects.contains(&Effect::SubjectPriority) && roles.is_empty() {
            return Err(Error::SubjectPriorityWithoutRoles);
        }

        let matchers = required::<'m'>(value)?.map(|(_, value)| {
            Ok(Matcher {
                expr: value.to_owned(),
                root: matcher::parse(value)?,
                r: None,
                p: None,
                decision_queries: Memo::default(),
                allowed_queries: Memo::default(),
            })
        });
        if role_domain_wildcard.is_some() && !roles.iter().any(|r| r.has_domain()) {
            return Err(Error::WildcardWithoutDomain);
        }
        let Directives {
            extra_columns,
            role_flags,
            request_shapes,
        } = parse_directives(conf, &requests, |ptype| match ptype {
            PType::P(p) => p.offset() < policies.len(),
            PType::G(g) => g.offset() < roles.len(),
        })?;
        let mut model = Model {
            requests,
            policies,
            roles,
            effects,
            matchers: matchers.collect::<Result<_, Error>>()?,
            name: name.to_owned(),
            max_hierarchy_level,
            role_domain_wildcard: role_domain_wildcard.map(str::to_owned),
            extra_columns,
            role_flags,
            request_shapes,
            prepared: Memo::default(),
            ivm_plans: Memo::default(),
            reflexive_columns: OnceCell::new(),
        };
        // Casbin binds one r and one p definition per enforce context.
        let reads = Key::<'m'>::all()
            .zip(&model.matchers)
            .map(|(k, matcher)| {
                let (rs, ps) = model.definitions_read(&matcher.root);
                let priority = matcher::variables(&matcher.root).find(|variable| {
                    matches!(model.token(variable), Some(Token::P(p, j))
                        if model.policies[p][usize::from(j)] == Field::Priority)
                });
                if let Some(field) = priority {
                    return Err(Error::PriorityInMatcher {
                        matcher: k.to_string(),
                        field: field.replacen('_', ".", 1),
                    });
                }
                let unbindable = |first: String, second: String| Error::UnbindableMatcher {
                    matcher: k.to_string(),
                    first,
                    second,
                };
                match (&rs[..], &ps[..]) {
                    ([first, second, ..], _) => {
                        Err(unbindable(first.to_string(), second.to_string()))
                    }
                    (_, [first, second, ..]) => {
                        Err(unbindable(first.to_string(), second.to_string()))
                    }
                    _ => Ok((rs.first().copied(), ps.first().copied())),
                }
            })
            .collect::<Result<Vec<_>, Error>>()?;
        for (matcher, (r, p)) in model.matchers.iter_mut().zip(reads) {
            (matcher.r, matcher.p) = (r, p);
        }
        // Validates the matchers: their other queries differ only in effect, rules and which
        // role calls join closures.
        for matcher in &model.matchers {
            model.compiled_decision_query(matcher, model.effects[0], matcher.p)?;
            model.compiled_allowed_query(
                matcher,
                model.effects[0],
                matcher.p,
                Check {
                    keys: FieldSet::ALL,
                    nonempty: FieldSet::default(),
                    ordinal: 1,
                },
            )?;
        }
        Ok(model)
    }

    /// The decision query of `matcher` with `effect` over the rules of policy definition `rules`,
    /// compiled on first use.
    fn compiled_decision_query(
        &self,
        matcher: &Matcher,
        effect: Effect,
        rules: Option<Key<'p'>>,
    ) -> Result<Rc<str>, Error> {
        matcher.decision_queries.get_or_try_insert_with(
            (effect, rules),
            |_| false,
            || Ok(self.compile_decision_query(matcher, effect, rules)?.into()),
        )
    }

    /// The allowed query of `matcher` with `effect` over the rules of policy definition `rules`
    /// for `check`, compiled on first use.
    fn compiled_allowed_query(
        &self,
        matcher: &Matcher,
        effect: Effect,
        rules: Option<Key<'p'>>,
        check: Check,
    ) -> Result<AllowedQuery, Error> {
        matcher.allowed_queries.get_or_try_insert_with(
            (effect, rules, check),
            |_| false,
            || Ok(self.compile_allowed_query(matcher, effect, rules, check)?),
        )
    }

    /// The r and p definitions whose fields matcher `root` reads.
    fn definitions_read(&self, root: &rhai::Expr) -> (Vec<Key<'r'>>, Vec<Key<'p'>>) {
        let (rs, ps): (Vec<_>, Vec<_>) = matcher::variables(root)
            .filter_map(|v| self.token(v))
            .partition_map(|token| match token {
                Token::R(r, _) => Either::Left(r),
                Token::P(p, _) => Either::Right(p),
            });
        (
            rs.into_iter().unique().collect(),
            ps.into_iter().unique().collect(),
        )
    }

    /// The token an escaped matcher variable is, if it names a field.
    pub fn token(&self, variable: &str) -> Option<Token> {
        let (key, field) = variable.split_once('_')?;
        if let Ok(r) = key.parse::<Key<'r'>>() {
            let j = self
                .requests
                .get(r.offset())?
                .iter()
                .position(|f| f == field)?;
            Some(Token::R(r, j.try_into().ok()?))
        } else {
            let p = key.parse::<Key<'p'>>().ok()?;
            let j = self
                .policies
                .get(p.offset())?
                .iter()
                .position(|f| f.as_ref() == field)?;
            Some(Token::P(p, j.try_into().ok()?))
        }
    }

    /// The context an enforce() call names: definitions `r{context}`, `p{context}`, ... unless
    /// named by `r`, `p`, `e` or `m` themselves.
    pub fn context(&self, context: &str, [r, p, e, m]: [&str; 4]) -> Result<Context, crate::Error> {
        fn definition<const SECTION: char, T>(
            model: &Model,
            context: &str,
            name: &str,
            definitions: &[T],
        ) -> Result<Key<SECTION>, crate::Error> {
            let name = if name.is_empty() {
                format!("{SECTION}{context}")
            } else {
                name.to_owned()
            };
            name.parse::<Key<SECTION>>()
                .ok()
                .filter(|&k| k.offset() < definitions.len())
                .ok_or_else(|| crate::Error::UnknownDefinition {
                    model: model.name.clone(),
                    name,
                })
        }
        let enforce_context = Context {
            r: definition(self, context, r, &self.requests)?,
            p: definition(self, context, p, &self.policies)?,
            e: definition(self, context, e, &self.effects)?,
            m: definition(self, context, m, &self.matchers)?,
        };
        let matcher = &self.matchers[enforce_context.m];
        if matcher.r.is_some_and(|r| r != enforce_context.r)
            || matcher.p.is_some_and(|p| p != enforce_context.p)
        {
            let unbound = matcher::variables(&matcher.root)
                .find(|v| {
                    self.token(v).is_some_and(|token| match token {
                        Token::R(r, _) => r != enforce_context.r,
                        Token::P(p, _) => p != enforce_context.p,
                    })
                })
                .map_or_default(Unescape::to_unescaped);
            return Err(crate::Error::UnboundMatcherField {
                model: self.name.clone(),
                context: enforce_context.to_string(),
                field: unbound,
            });
        }
        Ok(enforce_context)
    }

    /// The decision query of `enforce_context`, which [`Model::context`] returned.
    pub fn decision_query(&self, enforce_context: Context) -> Rc<str> {
        let m = &self.matchers[enforce_context.m];
        self.compiled_decision_query(
            m,
            self.effects[enforce_context.e],
            m.rules(enforce_context.p),
        )
        .expect("a matcher compiles with every effect and rules")
    }

    /// The allowed query of `enforce_context` for `check`.
    pub fn allowed_query(&self, enforce_context: Context, check: Check) -> AllowedQuery {
        let m = &self.matchers[enforce_context.m];
        self.compiled_allowed_query(
            m,
            self.effects[enforce_context.e],
            m.rules(enforce_context.p),
            check,
        )
        .expect("a matcher compiles with every effect, rules and keys")
    }

    /// The value that `query` selects for `args`, with the plan the model keeps as `kept`, if
    /// given, prepared on first use.
    pub(crate) fn select_prepared<T: FromDatum + IntoDatum, Q: AsRef<str>>(
        &self,
        kept: Option<Prepared>,
        args: &[DatumWithOid],
        query: impl FnOnce() -> Q,
    ) -> spi::Result<Option<T>> {
        Spi::connect(|client| {
            let prepare = || {
                let types = args.iter().map(|arg| PgOid::from(arg.oid())).collect_vec();
                Ok::<_, spi::Error>(Rc::new(client.prepare(query().as_ref(), &types)?.keep()))
            };
            let statement = match kept {
                Some(kept) => self
                    .prepared
                    .get_or_try_insert_with(kept, |_| false, prepare)?,
                None => prepare()?,
            };
            client
                .select(&*statement, Some(1), args)?
                .first()
                .get_one::<T>()
        })
    }

    /// Maintenance plan `key`, kept by an earlier call unless `stale`, or else from `prepare`.
    pub(crate) fn kept_ivm_plan<E>(
        &self,
        key: crate::roles::IvmPlanKey,
        stale: impl FnOnce(&crate::roles::IvmPlan) -> bool,
        prepare: impl FnOnce() -> Result<Rc<crate::roles::IvmPlan>, E>,
    ) -> Result<Rc<crate::roles::IvmPlan>, E> {
        self.ivm_plans
            .get_or_try_insert_with(key, |plan| stale(plan), prepare)
    }

    pub fn role(&self, g: Key<'g'>) -> Option<RoleDefinition> {
        self.roles.get(g.offset()).copied()
    }

    /// Keys of the policy definitions.
    fn policy_keys(&self) -> impl Iterator<Item = Key<'p'>> {
        Key::<'p'>::all().take(self.policies.len())
    }

    /// Keys of the role definitions.
    pub fn role_keys(&self) -> impl Iterator<Item = Key<'g'>> {
        Key::<'g'>::all().take(self.roles.len())
    }

    /// The rule columns, as (policy definition, column), whose values role definition `g` keeps
    /// reflexive closure rows for: those a matcher compares with a request field in a top-level
    /// role call, which joins the closure when that field varies per row.
    pub fn reflexive_columns(&self, g: Key<'g'>) -> &[(Key<'p'>, usize)] {
        self.reflexive_columns
            .get_or_init(|| {
                self.role_keys()
                    .map(|g| (g, self.find_reflexive_columns(g)))
                    .collect()
            })
            .get(&g)
            .map_or(&[], Vec::as_slice)
    }

    fn find_reflexive_columns(&self, g: Key<'g'>) -> Vec<(Key<'p'>, usize)> {
        self.matchers
            .iter()
            .filter_map(|m| Some((m, m.p?)))
            .flat_map(|(m, p)| {
                let bound = self.bound(m);
                matcher::conjuncts(&m.root)
                    .filter_map(move |term| bound.role_join(term))
                    .filter(move |&(_, role, _, _)| role == g)
                    .map(move |(_, _, _, j)| (p, j))
            })
            .unique()
            .collect()
    }

    /// Rule types: the policy definitions followed by the role definitions.
    pub fn ptypes(&self) -> impl Iterator<Item = PType> + '_ {
        self.policy_keys()
            .map(PType::P)
            .chain(self.role_keys().map(PType::G))
    }

    /// Field names of rule type `ptype`, also its columns, e.g. `["sub", "obj", "act"]` for
    /// `p = sub, obj, act` and `["member", "role", "dom"]` for `g = _, _, _`.
    pub fn field_names(&self, ptype: impl Into<PType>) -> Option<Vec<&str>> {
        match ptype.into() {
            PType::P(p) => Some(
                self.policies
                    .get(p.offset())?
                    .iter()
                    .map(Field::as_ref)
                    .collect(),
            ),
            PType::G(g) => Some(self.role(g)?.fields().to_vec()),
        }
    }

    /// Whether role definition `g` has a domain.
    pub fn has_domain(&self, g: Key<'g'>) -> bool {
        self.role(g).is_some_and(RoleDefinition::has_domain)
    }

    /// The wildcard domain, if role definition `g` is domain-scoped and one is configured.
    pub fn wildcard(&self, g: Key<'g'>) -> Option<&str> {
        self.role_domain_wildcard
            .as_deref()
            .filter(|_| self.has_domain(g))
    }

    /// The constraints and hints of role definition `g`.
    fn role_flags(&self, g: Key<'g'>) -> RoleFlags {
        self.role_flags.get(&g).copied().unwrap_or_default()
    }

    pub fn is_tree(&self, g: Key<'g'>) -> bool {
        self.role_flags(g).contains(RoleFlags::TREE)
    }

    pub fn is_leafy(&self, g: Key<'g'>) -> bool {
        self.role_flags(g).contains(RoleFlags::LEAFY)
    }

    pub fn is_deep(&self, g: Key<'g'>) -> bool {
        self.role_flags(g).contains(RoleFlags::DEEP)
    }
}

/// Prints the model as Casbin model config text.
impl fmt::Display for Model {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "[request_definition]")?;
        for (r, fields) in Key::<'r'>::all().zip(&self.requests) {
            writeln!(f, "{r} = {fields}", fields = fields.join(", "))?;
        }
        writeln!(f, "\n[policy_definition]")?;
        for (p, fields) in Key::<'p'>::all().zip(&self.policies) {
            writeln!(f, "{p} = {fields}", fields = fields.iter().format(", "))?;
        }
        if !self.roles.is_empty() {
            writeln!(f, "\n[role_definition]")?;
            for (g, r) in self.role_keys().zip(&self.roles) {
                writeln!(f, "{g} = {r}")?;
            }
        }
        writeln!(f, "\n[policy_effect]")?;
        for (k, e) in Key::<'e'>::all().zip(&self.effects) {
            writeln!(f, "{k} = {e}")?;
        }
        writeln!(f, "\n[matchers]")?;
        for (k, m) in Key::<'m'>::all().zip(&self.matchers) {
            writeln!(f, "{k} = {matcher}", matcher = m.expr.to_unescaped())?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(super) fn ptype(ptype: &str) -> PType {
        ptype.parse().unwrap()
    }

    pub(crate) const RBAC_DOM: &str = "
[request_definition]
r = sub, dom, obj, act
[policy_definition]
p = sub, dom, obj, act, eft
[role_definition]
g = _, _, _
g2 = _, _
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && g2(r.obj, p.obj) && r.act == p.act
";

    const TENANT: &str = "
[request_definition]
r = sub, tenant, obj, act
[policy_definition]
p = sub, tenant, obj, act, eft, priority
[role_definition]
g = _, _, _
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = (r.tenant == p.tenant || p.tenant == \"*\") && (r.act == p.act || p.act == \"*\") && keyMatch(r.obj, p.obj) && g(r.sub, p.sub, r.tenant)
";

    pub(crate) fn compile(conf: &str, level: i32, wildcard: Option<&str>) -> Result<Model, String> {
        Model::try_new("test", conf, level, wildcard).map_err(|e| e.to_string())
    }

    #[test]
    fn compiles_rbac_with_domains() {
        let c = compile(RBAC_DOM, 10, None).unwrap();
        assert_eq!(c.requests, [["sub", "dom", "obj", "act"]]);
        assert_eq!(
            c.role(Key::default()),
            Some(RoleDefinition::GroupingWithDomain)
        );
        assert_eq!(c.effects, [Effect::AllowAndNotDeny]);
        assert_eq!(c.field_names(ptype("g2")).unwrap(), ["member", "role"]);
        assert_eq!(c.field_names(ptype("p2")), None);
        assert_eq!(c.role(Key::new(3)), None);
        assert_eq!(
            c.ptypes().map(|t| t.to_string()).collect::<Vec<_>>(),
            ["p", "g", "g2"]
        );
        assert!(c.decision_query(Context::default()).contains("not exists"));
    }

    #[test]
    fn suggests_an_index_per_hinted_query_shape() {
        let rule_indexes = |conf: &str, hints: &str| -> Vec<String> {
            let request = conf.lines().find(|l| l.starts_with("r = ")).unwrap();
            let hinted = format!("{request}\n#[pg_casbin.hints] {hints}");
            compile(&conf.replace(request, &hinted), 10, None)
                .unwrap()
                .create_suggested_index_stmt_iter()
                .filter_map(|stmt| {
                    let columns = stmt.strip_prefix("CREATE INDEX ")?.split_once(" ON ")?.1;
                    Some(columns.strip_prefix("pgcasbin.rule_test__p ")?.to_owned())
                })
                .collect()
        };
        // Constant columns lead; the primary key serves the shape whose order is the fields'.
        assert_eq!(
            rule_indexes(RBAC, "req(const, const, var), req(var, const, const)"),
            [r#"("obj", "act", "sub")"#]
        );
        assert_eq!(
            rule_indexes(RBAC, "req(const, var, const)"),
            [r#"("sub", "act", "obj")"#]
        );
        // Shapes giving the same order share an index.
        assert_eq!(
            rule_indexes(RBAC, "req(var, const, var), req(var, const, const)"),
            [r#"("obj", "sub", "act")"#, r#"("obj", "act", "sub")"#]
        );
        assert_eq!(
            rule_indexes(RBAC, "req(var, var, var), req(const, const, const)"),
            [] as [&str; 0]
        );
        // The field a pattern matches is in no index but the one of patterns.
        assert_eq!(
            rule_indexes(TENANT, "req(const, const, var, const)"),
            [
                r#"("sub", "tenant", "act")"#,
                r#"("sub", "tenant", "act", "obj") WHERE strpos("obj", '*') > 0"#
            ]
        );
    }

    #[test]
    fn compiles_tenant_model() {
        let c = compile(TENANT, 10, Some("*")).unwrap();
        assert_eq!(c.effects, [Effect::Priority]);
        let decision_query = c.decision_query(Context::default());
        assert_eq!(
            c.ptypes().map(|t| t.to_string()).collect::<Vec<_>>(),
            ["p", "g"]
        );
        assert_eq!(c.field_names(ptype("p")).unwrap().len(), 6);
        assert!(decision_query.contains("g_closure.dom in ($2, '*')"));
        assert!(
            decision_query.contains("(p.\"tenant\" = any(array[$2, '*']::text[]))"),
            "{decision_query}"
        );
        assert!(
            decision_query.contains("pgcasbin.rule_test__p"),
            "{decision_query}"
        );
        let ddl: Vec<String> = c.create_suggested_index_stmt_iter().collect();
        for stmt in [
            r#"CREATE INDEX rule_test__p_casbin1 ON pgcasbin.rule_test__p ("sub", "tenant", "act")"#,
            r#"CREATE INDEX rule_test__p_casbin2 ON pgcasbin.rule_test__p ("tenant", "sub", "act")"#,
            r#"CREATE INDEX rule_test__p_casbin3 ON pgcasbin.rule_test__p ("act", "sub", "tenant")"#,
            r#"CREATE STATISTICS pgcasbin.rule_test__p_casbin4 ON "sub", "tenant", "act" FROM pgcasbin.rule_test__p"#,
            "CREATE INDEX _role_closure_test__g_casbin1 ON pgcasbin._role_closure_test__g (role, dom, member)",
            "CREATE STATISTICS pgcasbin._role_closure_test__g_casbin2 ON dom, member, role FROM pgcasbin._role_closure_test__g",
        ] {
            assert!(ddl.iter().any(|s| s == stmt), "missing {stmt}: {ddl:#?}");
        }
    }

    #[test]
    fn rejects_unsupported_models() {
        let conf = RBAC_DOM.replace("r.act == p.act", "myFunc(r.act, p.act)");
        assert!(compile(&conf, 10, None).err().unwrap().contains("myFunc"));
        let conf = RBAC_DOM.replace("r.act == p.act", "r.sub.Owner == p.sub");
        assert!(compile(&conf, 10, None).err().unwrap().contains("ABAC"));
        let conf = RBAC_DOM.replace("r.act == p.act", "eval(p.act)");
        assert!(compile(&conf, 10, None).err().unwrap().contains("eval"));
        let conf = RBAC_DOM.replace(
            "r.act == p.act",
            "r.act == p.act && r.sub != \"root\" && !(r.act in [\"purge\"])",
        );
        assert!(compile(&conf, 10, None).is_ok());
        let conf = RBAC_DOM.replace("g = _, _, _", "g = _, _");
        assert!(
            compile(&conf, 10, Some("*"))
                .err()
                .unwrap()
                .contains("role_domain_wildcard")
        );
    }

    pub(super) const RBAC: &str = "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[role_definition]
g = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
";

    const TENANT_COMMENTED: &str = "
[request_definition]
r = sub, tenant, obj, act
[policy_definition]
p = sub, tenant, obj, act, eft, priority
[role_definition]
g = _, _, _
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = (r.tenant == p.tenant || p.tenant == \"*\") && keyMatch(r.obj, p.obj) && g(r.sub, p.sub, r.tenant) # comment
";

    /// The config in `Model`'s doc comment, field by field.
    #[test]
    fn documented_model() {
        let m = compile(
            "[request_definition]\nr = sub, obj, act\n\
             [policy_definition]\np = sub, obj, act\n\
             [role_definition]\ng = _, _\ng2 = _, _, _\n\
             [policy_effect]\ne = some(where (p.eft == allow))\n\
             [matchers]\nm = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act",
            10,
            None,
        )
        .unwrap();
        assert_eq!(m.requests, [["sub", "obj", "act"]]);
        assert_eq!(m.policies, [["sub", "obj", "act"].map(Field::from)]);
        assert_eq!(
            m.roles,
            [RoleDefinition::Grouping, RoleDefinition::GroupingWithDomain]
        );
        assert_eq!(m.effects, [Effect::Allow]);
        assert_eq!(
            m.matchers[0].expr,
            "g(r_sub, p_sub) && r_obj == p_obj && r_act == p_act"
        );
        assert_eq!(
            (m.matchers[0].r, m.matchers[0].p),
            (Some(Key::default()), Some(Key::default()))
        );
        assert_eq!(m.field_names(ptype("p")).unwrap(), ["sub", "obj", "act"]);
        assert_eq!(m.field_names(ptype("g")).unwrap(), ["member", "role"]);
        assert_eq!(
            m.field_names(ptype("g2")).unwrap(),
            ["member", "role", "dom"]
        );
        assert_eq!(
            m.ptypes().map(|t| t.to_string()).collect::<Vec<_>>(),
            ["p", "g", "g2"]
        );
    }

    /// The model prints back as config text, which parses to the same model.
    #[test]
    fn model_prints_as_config() {
        let m = compile(TENANT_COMMENTED, 10, None).unwrap();
        assert_eq!(
            m.to_string(),
            "[request_definition]\nr = sub, tenant, obj, act\n\n\
             [policy_definition]\np = sub, tenant, obj, act, eft, priority\n\n\
             [role_definition]\ng = _, _, _\n\n\
             [policy_effect]\ne = priority(p.eft) || deny\n\n\
             [matchers]\nm = (r.tenant == p.tenant || p.tenant == \"*\") && keyMatch(r.obj, p.obj) && g(r.sub, p.sub, r.tenant)\n"
        );
        for dir in std::fs::read_dir(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/casbin-go/cases"
        ))
        .unwrap()
        {
            let conf = std::fs::read_to_string(dir.unwrap().path().join("model.conf")).unwrap();
            let m = compile(&conf, 10, None).unwrap();
            let reparsed = compile(&m.to_string(), 10, None).unwrap();
            let decision_queries = |m: &Model| {
                m.matchers
                    .iter()
                    .map(|m| m.decision_queries.0.borrow().clone())
                    .collect::<Vec<_>>()
            };
            assert_eq!(reparsed.to_string(), m.to_string(), "{conf}");
            assert_eq!(decision_queries(&reparsed), decision_queries(&m), "{conf}");
        }
    }

    #[test]
    fn rejects_unsupported_definitions() {
        let err = |conf: String| compile(&conf, 10, None).err().unwrap();
        assert!(err(RBAC.replace("g = _, _", "g = _, _, (_, _)")).contains("role definition g"));
        assert!(
            err(RBAC.replace(
                "p = sub, obj, act",
                "p = sub, obj, act\np2 = a, b, c, d, e, f, g"
            ))
            .contains("policy definition p2 has 7 fields")
        );
        // Like Casbin's effectors, which compare the escaped effect with fixed strings.
        assert!(
            err(RBAC.replace(
                "e = some(where (p.eft == allow))",
                "e = some(where (p.eft == allow))\ne2 = some(where (p2.eft == allow))"
            ))
            .contains("policy effect some(where (p2.eft == allow))")
        );
        let policies = |n: usize| {
            Key::<'p'>::all()
                .take(n)
                .map(|p| format!("{p} = sub, obj, act"))
                .join("\n")
        };
        assert!(compile(&RBAC.replace("p = sub, obj, act", &policies(255)), 10, None).is_ok());
        assert_eq!(
            err(RBAC.replace(
                "p = sub, obj, act",
                &format!("{policies}\np256 = sub, obj, act", policies = policies(255))
            )),
            "section p has more than 255 definitions"
        );
        assert!(
            err(RBAC.replace("[matchers]\nm = ", "[matchers]\nm2 = "))
                .contains("missing definition \"m\"")
        );
        assert!(
            err(RBAC.replace("e = some(where (p.eft == allow))", "e = max(p.eft)"))
                .contains("policy effect")
        );
        assert!(
            err(RBAC.replace("p = sub, obj, act", "p = a, b, c, d, e, f, g"))
                .contains("at most 6 are supported")
        );
        // Fields name the columns of the rule table, next to id.
        assert!(
            err(RBAC.replace("p = sub, obj, act", "p = sub, obj, sub"))
                .contains("policy definition p has field \"sub\" twice")
        );
        assert!(
            err(RBAC.replace("p = sub, obj, act", "p = id, obj, act"))
                .contains("policy definition p has field \"id\"")
        );
    }

    const MULTIPLE: &str = "
[request_definition]
r = sub, obj, act
r2 = sub, obj
[policy_definition]
p = sub, obj, act
p2 = sub, obj, eft
p3 = a, b
[role_definition]
g = _, _
[policy_effect]
e = some(where (p.eft == allow))
e2 = !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
m2 = r2.sub == p2.sub && r2.obj == p2.obj
m3 = r.sub == \"root\"
m4 = r.sub == \"p3_admin\"
";

    #[test]
    fn compiles_each_matcher_per_effect_and_rules() {
        let m = compile(MULTIPLE, 10, None).unwrap();
        assert_eq!(
            m.ptypes().map(|t| t.to_string()).collect::<Vec<_>>(),
            ["p", "p2", "p3", "g"]
        );
        assert_eq!(m.field_names(ptype("p2")).unwrap(), ["sub", "obj", "eft"]);
        assert_eq!(m.field_names(ptype("p3")).unwrap(), ["a", "b"]);
        assert_eq!("p1".parse::<PType>(), Err(()));
        assert_eq!(m.field_names(ptype("p4")), None);
        let compiled = || {
            m.matchers
                .iter()
                .map(|m| {
                    let mut decision_queries: Vec<_> =
                        m.decision_queries.0.borrow().keys().copied().collect();
                    decision_queries.sort_by_key(|&(e, rules)| (format!("{e:?}"), rules));
                    (m.r, m.p, decision_queries)
                })
                .collect::<Vec<_>>()
        };
        use Effect::{Allow, DenyOverride};
        // Creating the model compiles a decision query per matcher, which validates it.
        let (r, r2) = (Key::new(1), Key::new(2));
        let (p, p2, p3) = (Key::new(1), Key::new(2), Key::new(3));
        assert_eq!(
            compiled(),
            [
                (Some(r), Some(p), vec![(Allow, Some(p))]),
                (Some(r2), Some(p2), vec![(Allow, Some(p2))]),
                // m3 reads no p field: evaluated once against an empty rule, whatever the p.
                (Some(r), None, vec![(Allow, None)]),
                (Some(r), None, vec![(Allow, None)]),
            ]
        );
        let decision_query = |enforce_context: &str| {
            let enforce_context = m
                .context(
                    "",
                    ["r", "p", "e", "m"].map(|s| context_part(enforce_context, s)),
                )
                .unwrap();
            m.decision_query(enforce_context).to_string()
        };
        assert_eq!(decision_query("r p2 e m3"), decision_query("r p3 e m3"));
        assert!(!decision_query("r p e m3").contains("rule_test"));
        assert!(decision_query("r p3 e m4").contains("pgcasbin.rule_test__p3 "));
        assert!(!decision_query("r p2 e m4").contains("rule_test"));
        assert_eq!(decision_query("r p2 e2 m3"), "select true");
        assert!(decision_query("r2 p2 e m2").contains("pgcasbin.rule_test__p2 "));
        assert!(decision_query("r2 p2 e m2").contains("($1 = p2.\"sub\")"));
        // The eft field of the context's policy definition decides.
        assert!(decision_query("r2 p2 e2 m2").contains("p2.\"eft\" = 'deny'"));
        // Others are compiled on first use; contexts differing in an unread p share one.
        let m4 = &compiled()[3].2;
        assert_eq!(m4, &[(Allow, None), (Allow, Some(p3))]);
        assert_eq!(
            compiled()[2].2,
            [(Allow, None), (DenyOverride, None)],
            "m3 in contexts with p, p2, p3 and e, e2"
        );
        let ddl: Vec<String> = m.create_suggested_index_stmt_iter().collect();
        for stmt in [
            r#"CREATE INDEX rule_test__p_casbin1 ON pgcasbin.rule_test__p ("obj", "sub", "act")"#,
            r#"CREATE INDEX rule_test__p2_casbin1 ON pgcasbin.rule_test__p2 ("obj", "sub")"#,
        ] {
            assert!(ddl.iter().any(|s| s == stmt), "missing {stmt}: {ddl:#?}");
        }
        // The primary key, on the fields in order, serves indexes they lead.
        for columns in [r#"("sub", "obj", "act")"#, r#"("sub", "obj")"#] {
            assert!(!ddl.iter().any(|s| s.ends_with(columns)), "{ddl:#?}");
        }
        assert_eq!(
            ddl.len(),
            ddl.iter().collect::<std::collections::HashSet<_>>().len()
        );
        // Matchers that no context can evaluate are rejected.
        let err = |m5: &str| {
            compile(&format!("{MULTIPLE}m5 = {m5}\n"), 10, None)
                .err()
                .unwrap()
        };
        assert_eq!(
            err("r.sub == p.sub && r.obj == p2.obj"),
            "matcher m5 reads fields of p and p2, which no enforce context binds together"
        );
        assert_eq!(
            err("r2.sub == p.sub && r.obj == p.obj"),
            "matcher m5 reads fields of r2 and r, which no enforce context binds together"
        );
    }

    /// The definition of `section` in a context written as `r2 p2 e m2`.
    fn context_part<'a>(enforce_context: &'a str, section: &str) -> &'a str {
        enforce_context
            .split(' ')
            .find(|d| d.starts_with(section))
            .unwrap()
    }

    #[test]
    fn enforce_context_names_definitions_like_casbin() {
        let m = compile(MULTIPLE, 10, None).unwrap();
        let enforce_context = |context: &str, names: [&str; 4]| {
            m.context(context, names)
                .map(|c| c.to_string())
                .map_err(|e| e.to_string())
        };
        assert_eq!(enforce_context("", ["", "", "", ""]).unwrap(), "r, p, e, m");
        assert_eq!(
            enforce_context("2", ["", "", "", ""]).unwrap(),
            "r2, p2, e2, m2"
        );
        assert_eq!(
            enforce_context("2", ["", "", "e", ""]).unwrap(),
            "r2, p2, e, m2"
        );
        assert_eq!(
            enforce_context("", ["", "p3", "", "m3"]).unwrap(),
            "r, p3, e, m3"
        );
        for (context, names, missing) in [
            ("3", ["", "", "", ""], "r3"),
            ("1", ["", "", "", ""], "r1"),
            ("", ["", "", "e3", ""], "e3"),
            ("", ["", "", "", "p"], "p"),
            ("", ["", "p02", "", ""], "p02"),
        ] {
            assert_eq!(
                enforce_context(context, names).unwrap_err(),
                format!("model \"test\" has no definition \"{missing}\"")
            );
        }
        assert_eq!(
            enforce_context("", ["", "p2", "", ""]).unwrap_err(),
            "matcher of model \"test\" reads p.sub, which enforce context (r, p2, e, m) does not bind"
        );
    }
}
