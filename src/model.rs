//! Casbin models as pg_casbin supports them: read from casbin-rs's [`casbin::DefaultModel`],
//! compiled to SQL over per-model rule tables and the tables derived from them (see [`crate::ddl`],
//! [`crate::roles`] and [`crate::matcher`]), and managed by pgcasbin.create_model/drop_model, which
//! run as the extension owner for role pgcasbin_admin.

use crate::EXTSCHEMA;
use crate::matcher::{self, CandidateQueries, ExceptionQueries, FieldSet, Unescape};
use crate::pg::UnwrapOrPgError;
use casbin::Model as _;
use itertools::{Either, Itertools};
use pgrx::prelude::*;
use pgrx::spi::{SpiClient, SpiTupleTable};
use pgrx::{GucContext, GucFlags, GucRegistry, GucSetting};
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::num::NonZeroU8;
use std::ops;
use std::rc::Rc;
use strum::IntoEnumIterator;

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

    // Per-backend state, not stored in pgcasbin.model.
    /// The decision query of each [`Context`], prepared on its first enforce().
    prepared_decisions: Memo<Context, Rc<spi::OwnedPreparedStatement>>,
    /// The queries counting candidates while planning, prepared on first use.
    prepared_counts: Memo<PreparedCount, Rc<spi::OwnedPreparedStatement>>,
    /// The exceptions and default decision queries of a context's request field (see
    /// `pgcasbin._exceptions()`), prepared on first use.
    prepared_exceptions:
        Memo<(Context, usize, crate::enforce::Kept), Rc<spi::OwnedPreparedStatement>>,
    /// The has_link query of each role definition, prepared on its first has_link().
    prepared_has_links: Memo<Key<'g'>, Rc<spi::OwnedPreparedStatement>>,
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

const _: () = {
    assert!(size_of::<Key<'p'>>() == 1);
    assert!(size_of::<Option<Key<'p'>>>() == 1);
};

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

// TODO: merge the variant into the key's byte, as 1 bit and a 7-bit key.
const _: () = assert!(size_of::<PType>() == 2 && size_of::<Option<PType>>() == 2);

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

/// A kept query counting candidates: its context, the request field listed, and the limit it
/// counts up to.
pub(crate) type PreparedCount = (Context, usize, i64);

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
    /// `priority`, which orders rules for the priority effects, lowest first.
    Priority,
    /// `dom`, the domain in which subjectPriority ranks the rule's subject.
    Dom,
    #[strum(default, transparent)]
    Other(String),
}

/// A matcher variable naming a request or policy field, by definition and position.
///
/// `p2_obj` with `p2 = sub, obj` is `Token::P(p2, 1)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Token {
    R(Key<'r'>, u8),
    P(Key<'p'>, u8),
}

// TODO: merge the variant into the key's byte, as 1 bit and a 7-bit key.
const _: () = {
    assert!(size_of::<Token>() == 3);
    assert!(size_of::<Option<Token>>() == 3);
};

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

const _: () = {
    assert!(size_of::<RoleDefinition>() == 1);
    assert!(size_of::<Option<RoleDefinition>>() == 1);
};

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

/// The flags a `#[pg_casbin.constraints]` line names.
static CONSTRAINT_FLAGS: phf::Map<&str, RoleFlags> = phf::phf_map! {
    "tree" => RoleFlags::TREE,
};

/// The flags a `#[pg_casbin.hints]` line names.
static HINT_FLAGS: phf::Map<&str, RoleFlags> = phf::phf_map! {
    "leafy" => RoleFlags::LEAFY,
    "deep" => RoleFlags::DEEP,
};

#[cfg(any(test, feature = "pg_test", feature = "pg_bench"))]
impl RoleFlags {
    /// The directive lines declaring these flags, to follow a role definition.
    pub fn directive_lines(self) -> String {
        [Directive::Constraints, Directive::Hints]
            .into_iter()
            .filter_map(|d| {
                let names = d
                    .role_flags()?
                    .flags
                    .entries()
                    .filter(|&(_, &f)| self.contains(f))
                    .map(|(name, _)| name)
                    .join(", ");
                (!names.is_empty()).then(|| format!("{d} {names}\n"))
            })
            .collect()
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
    /// The expression as casbin-rs escapes it (see [`matcher::parse`]).
    pub expr: String,
    /// The request definition whose fields it reads, which an enforce context must name.
    pub r: Option<Key<'r'>>,
    /// The policy definition whose fields it reads, which an enforce context must name.
    pub p: Option<Key<'p'>>,
    /// [`Model::compile_decision_query`] by effect, the policy definition whose rules it reads (see
    /// [`Matcher::rules`]) and the correlated request fields, compiled on first use; enforce()
    /// runs them and the planner hook inlines them.
    decision_queries: Memo<(Effect, Option<Key<'p'>>, FieldSet), Rc<str>>,
    /// [`Model::compile_candidates_query`] by effect, the policy definition whose rules it reads
    /// and the request field, compiled on first use; None where the values cannot be listed.
    candidates: Memo<(Effect, Option<Key<'p'>>, usize), Option<Rc<CandidateQueries>>>,
    /// [`Model::compile_exception_queries`], kept likewise.
    exceptions: Memo<(Effect, Option<Key<'p'>>, usize), Option<Rc<ExceptionQueries>>>,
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

/// A `#[pg_casbin.*]` comment line of a model config, about the definition it follows.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, strum::Display, strum::IntoStaticStr, strum::EnumIter,
)]
pub(crate) enum Directive {
    /// Extra columns of a rule table.
    #[strum(serialize = "#[pg_casbin.extra_columns]")]
    ExtraColumns,
    /// Constraints of a role definition.
    #[strum(serialize = "#[pg_casbin.constraints]")]
    Constraints,
    /// Hints on the shape of a role definition's links.
    #[strum(serialize = "#[pg_casbin.hints]")]
    Hints,
}

/// The role flags a directive names, with what they are called and those supported, for errors.
struct RoleFlagNames {
    flags: &'static phf::Map<&'static str, RoleFlags>,
    kind: &'static str,
    supported: &'static str,
}

impl Directive {
    /// What kind of definition it must follow.
    const fn follows(self) -> &'static str {
        match self {
            Self::ExtraColumns => "a policy or role definition",
            Self::Constraints | Self::Hints => "a role definition",
        }
    }

    const fn role_flags(self) -> Option<RoleFlagNames> {
        match self {
            Self::ExtraColumns => None,
            Self::Constraints => Some(RoleFlagNames {
                flags: &CONSTRAINT_FLAGS,
                kind: "constraint",
                supported: "tree",
            }),
            Self::Hints => Some(RoleFlagNames {
                flags: &HINT_FLAGS,
                kind: "hint",
                supported: "leafy, deep",
            }),
        }
    }
}

/// A section of a model config, as its header names it.
#[derive(Clone, Copy, PartialEq, Eq, strum::EnumString)]
#[strum(serialize_all = "snake_case")]
enum Section {
    RequestDefinition,
    PolicyDefinition,
    RoleDefinition,
    PolicyEffect,
    Matchers,
}

/// The `#[pg_casbin.*]` lines of a model config, which Casbin skips as comments.
#[derive(Default)]
struct Directives {
    /// SQL column definitions by the policy or role definition they follow.
    extra_columns: HashMap<PType, String>,
    /// Constraints and hints by the role definition they follow.
    role_flags: BTreeMap<Key<'g'>, RoleFlags>,
}

/// The directives of a model config, each on the line after the definition it is about:
///
/// ```text
/// [policy_definition]
/// p = sub, obj, act
/// #[pg_casbin.extra_columns] product text not null, created_at timestamptz default now()
/// [role_definition]
/// g2 = _, _, _
/// #[pg_casbin.constraints] tree
/// #[pg_casbin.hints] leafy
/// ```
///
/// gives extra columns `{p: "product text not null, created_at timestamptz default now()"}` and
/// role flags `{g2: TREE | LEAFY}`.
fn parse_directives(conf: &str) -> Result<Directives, Error> {
    let mut directives = Directives::default();
    let mut flagged = HashSet::new();
    let (mut section, mut key) = (None, None);
    for line in conf.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            (section, key) = (name.parse::<Section>().ok(), None);
        } else if let Some((directive, value)) =
            Directive::iter().find_map(|d| Some((d, line.strip_prefix(<&str>::from(d))?)))
        {
            let misplaced = || Error::MisplacedDirective(directive, line.to_owned());
            let key: &str = key.ok_or_else(misplaced)?;
            let unloaded = |()| Error::DirectiveOfUnloadedDefinition(directive, key.to_owned());
            let duplicate = || Error::DuplicateDirective(directive, key.to_owned());
            match (directive.role_flags(), section) {
                (Some(names), Some(Section::RoleDefinition)) => {
                    let gtype: Key<'g'> = key.parse().map_err(unloaded)?;
                    if !flagged.insert((directive, gtype)) {
                        return Err(duplicate());
                    }
                    let flags = value.split(',').map(str::trim).try_fold(
                        RoleFlags::empty(),
                        |flags, name| {
                            let flag = names.flags.get(&name.to_lowercase()).ok_or_else(|| {
                                Error::UnknownRoleFlag {
                                    kind: names.kind,
                                    supported: names.supported,
                                    role: key.to_owned(),
                                    name: name.to_owned(),
                                }
                            })?;
                            Ok::<_, Error>(flags | *flag)
                        },
                    )?;
                    *directives.role_flags.entry(gtype).or_default() |= flags;
                }
                (None, Some(s @ (Section::PolicyDefinition | Section::RoleDefinition))) => {
                    let ptype = match s {
                        Section::PolicyDefinition => key.parse().map(PType::P),
                        _ => key.parse().map(PType::G),
                    }
                    .map_err(unloaded)?;
                    if directives
                        .extra_columns
                        .insert(ptype, value.trim().to_owned())
                        .is_some()
                    {
                        return Err(duplicate());
                    }
                }
                _ => return Err(misplaced()),
            }
        } else if line.starts_with("#[pg_casbin.") {
            return Err(Error::UnknownDirective(line.to_owned()));
        } else if !line.starts_with(['#', ';'])
            && let Some((name, _)) = line.split_once('=')
        {
            key = Some(name.trim());
        }
    }
    Ok(directives)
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

        let matchers = required::<'m'>(value)?
            .map(|(_, value)| Matcher {
                expr: value.to_owned(),
                r: None,
                p: None,
                decision_queries: Memo::default(),
                candidates: Memo::default(),
                exceptions: Memo::default(),
            })
            .collect();
        if role_domain_wildcard.is_some() && !roles.iter().any(|r| r.has_domain()) {
            return Err(Error::WildcardWithoutDomain);
        }
        let Directives {
            extra_columns,
            role_flags,
        } = parse_directives(conf)?;
        let mut model = Model {
            requests,
            policies,
            roles,
            effects,
            matchers,
            name: name.to_owned(),
            max_hierarchy_level,
            role_domain_wildcard: role_domain_wildcard.map(str::to_owned),
            extra_columns,
            role_flags,
            prepared_decisions: Memo::default(),
            prepared_counts: Memo::default(),
            prepared_exceptions: Memo::default(),
            prepared_has_links: Memo::default(),
            ivm_plans: Memo::default(),
            reflexive_columns: OnceCell::new(),
        };
        if let Some(ptype) = model.extra_columns.keys().find(|&&t| match t {
            PType::P(p) => model.policies.get(p.offset()).is_none(),
            PType::G(g) => model.role(g).is_none(),
        }) {
            return Err(Error::DirectiveOfUnloadedDefinition(
                Directive::ExtraColumns,
                ptype.to_string(),
            ));
        }
        for (&gtype, &flags) in &model.role_flags {
            if model.role(gtype).is_none() {
                let directive = if flags.contains(RoleFlags::TREE) {
                    Directive::Constraints
                } else {
                    Directive::Hints
                };
                return Err(Error::DirectiveOfUnloadedDefinition(
                    directive,
                    gtype.to_string(),
                ));
            }
            if flags.contains(RoleFlags::DEEP) && !flags.contains(RoleFlags::TREE) {
                return Err(Error::DeepWithoutTree(gtype.to_string()));
            }
        }
        // Casbin binds one r and one p definition per enforce context.
        let reads = Key::<'m'>::all()
            .zip(&model.matchers)
            .map(|(k, matcher)| {
                let (rs, ps) = model.definitions_read(&*matcher::parse(&matcher.expr)?);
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
        // Validates the matchers: their other decision queries differ only in effect, rules and which role
        // calls join closures.
        for matcher in &model.matchers {
            model.compiled_decision_query(
                matcher,
                model.effects[0],
                matcher.p,
                FieldSet::default(),
            )?;
            model.compiled_decision_query(matcher, model.effects[0], matcher.p, FieldSet::ALL)?;
        }
        Ok(model)
    }

    /// The decision query of `matcher` with `effect` over the rules of policy definition `rules`,
    /// correlated by the request fields in `correlated`, compiled on first use.
    fn compiled_decision_query(
        &self,
        matcher: &Matcher,
        effect: Effect,
        rules: Option<Key<'p'>>,
        correlated: FieldSet,
    ) -> Result<Rc<str>, Error> {
        matcher.decision_queries.get_or_try_insert_with(
            (effect, rules, correlated),
            |_| false,
            || {
                Ok(self
                    .compile_decision_query(matcher, effect, rules, correlated)?
                    .into())
            },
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
            let root = matcher::parse(&matcher.expr).expect("compiled matcher parses");
            let unbound = matcher::variables(&root)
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

    /// The decision query of `enforce_context`, which [`Model::context`] returned, correlated by
    /// the request fields in `correlated`.
    pub fn decision_query(&self, enforce_context: Context, correlated: FieldSet) -> Rc<str> {
        let m = &self.matchers[enforce_context.m];
        self.compiled_decision_query(
            m,
            self.effects[enforce_context.e],
            m.rules(enforce_context.p),
            correlated,
        )
        .expect("a matcher compiles with every effect and rules")
    }

    /// The values request field `field` may take to be allowed in `enforce_context`, given the
    /// other fields as $1..$n (see [`Model::compile_candidates_query`]); None if they cannot be
    /// listed.
    pub fn candidates(
        &self,
        enforce_context: Context,
        field: usize,
    ) -> Option<Rc<CandidateQueries>> {
        let m = &self.matchers[enforce_context.m];
        let (effect, rules) = (self.effects[enforce_context.e], m.rules(enforce_context.p));
        let Ok(queries) = m
            .candidates
            .get_or_try_insert_with::<std::convert::Infallible>(
                (effect, rules, field),
                |_| false,
                || {
                    Ok(self
                        .compile_candidates_query(m, effect, rules, field)
                        .expect("a matcher compiles")
                        .map(Rc::from))
                },
            );
        queries
    }

    /// The default decision of request field `field` in `enforce_context` and the values that
    /// may be decided otherwise (see [`Model::compile_exception_queries`]); None if it has none.
    pub fn exceptions(
        &self,
        enforce_context: Context,
        field: usize,
    ) -> Option<Rc<ExceptionQueries>> {
        let m = &self.matchers[enforce_context.m];
        let (effect, rules) = (self.effects[enforce_context.e], m.rules(enforce_context.p));
        let Ok(queries) = m
            .exceptions
            .get_or_try_insert_with::<std::convert::Infallible>(
                (effect, rules, field),
                |_| false,
                || {
                    Ok(self
                        .compile_exception_queries(m, effect, rules, field)
                        .expect("a matcher compiles")
                        .map(Rc::from))
                },
            );
        queries
    }

    /// The model `name` from this backend's cache, compiled from pgcasbin.model on first use; None
    /// if there is no such model.
    pub fn cached(name: &str) -> Result<Option<Rc<Self>>, crate::Error> {
        // Drops the cached models if pgcasbin.model changed.
        let _ = model_relid_and_owner();
        if let Some(model) = MODELS.with(|cache| cache.borrow_mut().get(name)) {
            return Ok(Some(model));
        }
        let model = Spi::connect(|client| {
            #[allow(deprecated)]
            let stored = client.select(&stored_model_query(""), Some(1), &[name.into()])?;
            compile_stored(name, stored)
        })?;
        let Some(model) = model else {
            return Ok(None);
        };
        let model = Rc::new(model);
        let capacity = usize::try_from(MODEL_CACHE_SIZE.get()).unwrap_or(1);
        MODELS.with(|cache| cache.borrow_mut().insert(name, model.clone(), capacity));
        Ok(Some(model))
    }

    /// The decision query of `enforce_context`, prepared by `prepare` on first use.
    pub(crate) fn prepared_decision<E>(
        &self,
        enforce_context: Context,
        prepare: impl FnOnce() -> Result<Rc<spi::OwnedPreparedStatement>, E>,
    ) -> Result<Rc<spi::OwnedPreparedStatement>, E> {
        self.prepared_decisions
            .get_or_try_insert_with(enforce_context, |_| false, prepare)
    }

    /// The query counting the candidates of `count`, prepared by `prepare` on first use.
    pub(crate) fn prepared_count<E>(
        &self,
        count: PreparedCount,
        prepare: impl FnOnce() -> Result<Rc<spi::OwnedPreparedStatement>, E>,
    ) -> Result<Rc<spi::OwnedPreparedStatement>, E> {
        self.prepared_counts
            .get_or_try_insert_with(count, |_| false, prepare)
    }

    /// A kept statement of `field`, prepared by `prepare` on first use.
    pub(crate) fn prepared_exceptions<E>(
        &self,
        field: (Context, usize, crate::enforce::Kept),
        prepare: impl FnOnce() -> Result<Rc<spi::OwnedPreparedStatement>, E>,
    ) -> Result<Rc<spi::OwnedPreparedStatement>, E> {
        self.prepared_exceptions
            .get_or_try_insert_with(field, |_| false, prepare)
    }

    /// The has_link query of role definition `g`, prepared by `prepare` on first use.
    pub(crate) fn prepared_has_link<E>(
        &self,
        g: Key<'g'>,
        prepare: impl FnOnce() -> Result<Rc<spi::OwnedPreparedStatement>, E>,
    ) -> Result<Rc<spi::OwnedPreparedStatement>, E> {
        self.prepared_has_links
            .get_or_try_insert_with(g, |_| false, prepare)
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
            .filter_map(|m| Some((m, m.p?, matcher::parse(&m.expr).ok()?)))
            .flat_map(|(m, p, root)| {
                let bound = matcher::Bound {
                    model: self,
                    r: m.r,
                    p: m.p,
                };
                matcher::conjuncts(&root)
                    .filter_map(|term| bound.role_join(term))
                    .filter(|&(_, role, _, _)| role == g)
                    .map(|(_, _, _, j)| (p, j))
                    .collect::<Vec<_>>()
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

/// Selects model $1's conf, max_hierarchy_level and role_domain_wildcard, NULL where `options`
/// leaves them unset. Upgrade scripts before 0.4.0 refresh models while `options` is still named
/// `compiled`.
#[deprecated(
    since = "0.4.0",
    note = "remove in 1.0.0 with upgrades from before 0.4.0; read `options` directly"
)]
fn stored_model_query(locking_clause: &str) -> String {
    let option = |key: &str| {
        format!("(coalesce(to_jsonb(m)->'options', to_jsonb(m)->'compiled')->>'{key}')")
    };
    format!(
        "SELECT m.conf, {level}::int, {wildcard} FROM {EXTSCHEMA}.model m WHERE m.name = $1 {locking_clause}",
        level = option("max_hierarchy_level"),
        wildcard = option("role_domain_wildcard"),
    )
}

/// Model names: at most 32 lowercase letters, digits and single underscores, starting with a
/// letter, so they can be part of table names.
fn check_name(name: &str) -> Result<(), crate::Error> {
    let bytes = name.as_bytes();
    let valid = name.len() <= 32
        && bytes.first().is_some_and(u8::is_ascii_lowercase)
        && !name.ends_with('_')
        && !name.contains("__")
        && bytes
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_');
    valid.ok_or_else(|| crate::Error::InvalidModelName(name.to_owned()))
}

thread_local! {
    /// pgcasbin.model's oid and owner, InvalidOid until read and again once pgcasbin.model changes,
    /// when [`MODELS`] is dropped at the next access as well.
    static CATALOG: Cell<(pg_sys::Oid, pg_sys::Oid)> =
        const { Cell::new((pg_sys::InvalidOid, pg_sys::InvalidOid)) };
    /// This backend's compiled models.
    static MODELS: RefCell<ModelCache> = RefCell::default();
}

/// Compiled models by name, dropping the least recently used beyond a capacity.
#[derive(Default)]
struct ModelCache {
    /// Each model with the [`clock`](Self::clock) of its last use.
    models: HashMap<String, (Rc<Model>, u64)>,
    /// Uses so far, which orders them.
    clock: u64,
}

/// `pgcasbin.model_cache_size`, the compiled models each backend keeps.
static MODEL_CACHE_SIZE: GucSetting<i32> = GucSetting::<i32>::new(64);

pub fn register_gucs() {
    GucRegistry::define_int_guc(
        c"pgcasbin.model_cache_size",
        c"Compiled models each session keeps.",
        c"Beyond this many, the least recently used model is dropped and compiled again on its next use.",
        &MODEL_CACHE_SIZE,
        1,
        i32::MAX,
        GucContext::Userset,
        GucFlags::default(),
    );
}

impl ModelCache {
    fn get(&mut self, name: &str) -> Option<Rc<Model>> {
        self.clock += 1;
        let (model, used) = self.models.get_mut(name)?;
        *used = self.clock;
        Some(model.clone())
    }

    fn insert(&mut self, name: &str, model: Rc<Model>, capacity: usize) {
        while self.models.len() >= capacity
            && let Some(least_recently_used) = self
                .models
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(name, _)| name.clone())
        {
            self.models.remove(&least_recently_used);
        }
        self.clock += 1;
        self.models.insert(name.to_owned(), (model, self.clock));
    }

    fn remove(&mut self, name: &str) {
        self.models.remove(name);
    }

    fn clear(&mut self) {
        self.models.clear();
    }
}

unsafe extern "C-unwind" fn on_relcache(_arg: pg_sys::Datum, relid: pg_sys::Oid) {
    if relid == pg_sys::InvalidOid || CATALOG.with(|cell| cell.get().0 == relid) {
        CATALOG.take();
    }
}

/// Clears this backend's cached models when pgcasbin.model changes (see [`invalidate_model_relcache`]).
pub fn register_relcache_callback() {
    unsafe { pg_sys::CacheRegisterRelcacheCallback(Some(on_relcache), pg_sys::Datum::from(0)) }
}

/// Makes every backend drop its cached models at its next access.
fn invalidate_model_relcache() {
    unsafe { pg_sys::CacheInvalidateRelcacheByRelid(model_relid_and_owner().0) }
}

/// (relid, owner) of relation `pgcasbin.model`, read on first call and again after it changes,
/// which also drops the cached models.
pub fn model_relid_and_owner() -> (pg_sys::Oid, pg_sys::Oid) {
    let catalog = CATALOG.get();
    if catalog.0 != pg_sys::InvalidOid {
        catalog
    } else {
        MODELS.with(|cache| cache.borrow_mut().clear());
        let (relid, owner) = Spi::connect(|client| {
            client.select(
                &format!("select oid, relowner from pg_catalog.pg_class where oid = '{EXTSCHEMA}.model'::pg_catalog.regclass"),
                Some(1),
                &[],
            )?
            .first()
            .get_two::<pg_sys::Oid, pg_sys::Oid>()
        })
        .unwrap_or_pg_error();
        let catalog = (
            relid.expect("the model table exists"),
            owner.expect("the model table has an owner"),
        );
        CATALOG.set(catalog);
        catalog
    }
}

/// Parses and compiles a Casbin model; creates its rule tables, views, closure partitions, indexes,
/// statistics and triggers. Matchers are parsed by casbin-rs and translated to SQL: `&&`,
/// `||`, `!`, comparisons and `in` on r/p fields and literals, role calls (g, g2, ...),
/// keyMatch, and keyMatch2..5, regexMatch, globMatch, ipMatch (evaluated by casbin-rs through
/// SQL functions such as pgcasbin.key_match2). All five Casbin effects are supported, ordered as in
/// casbin-go. Sections may hold several definitions (r2, p2, e2, m2, ...), chosen per enforce()
/// call. eval(), attribute access, role-name matching functions and conditional role links are
/// rejected.
/// max_hierarchy_level: role links followed at most, as in casbin-go.
/// role_domain_wildcard: role links in this domain apply in every domain, like Casbin with a
/// keyMatch domain matching function and '*' links.
#[pg_extern(volatile, security_definer)]
fn create_model(
    conf: &str,
    model: default!(&str, "'default'"),
    max_hierarchy_level: default!(i32, 10),
    role_domain_wildcard: default!(Option<&str>, "NULL"),
) -> Result<(), crate::Error> {
    check_name(model)?;
    let compiled = Model::try_new(model, conf, max_hierarchy_level, role_domain_wildcard).map_err(
        |source| crate::Error::Config {
            name: model.to_owned(),
            source,
        },
    )?;
    for (ptype, columns) in &compiled.extra_columns {
        crate::pg::is_column_list(columns).ok_or_else(|| crate::Error::InvalidExtraColumns {
            ptype: ptype.to_string(),
            columns: columns.clone(),
        })?;
    }
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), crate::Error> {
        lock_model_table(client)?;
        let inserted = client
            .update(
                &format!(
                    "INSERT INTO {EXTSCHEMA}.model (name, conf, options)
                    VALUES ($1, $2, pg_catalog.jsonb_strip_nulls(pg_catalog.jsonb_build_object(
                        'max_hierarchy_level', $3::int, 'role_domain_wildcard', $4::text)))
                    ON CONFLICT (name) DO NOTHING
                    RETURNING 1"
                ),
                None,
                &[
                    model.into(),
                    conf.into(),
                    max_hierarchy_level.into(),
                    role_domain_wildcard.into(),
                ],
            )?
            .len();
        (inserted > 0).ok_or_else(|| crate::Error::ModelExists(model.to_owned()))?;
        create_model_relations(client, &compiled, true)
    })?;
    invalidate_model_relcache();
    Ok(())
}

/// Creates `model`'s tables, views and suggested indexes, with the rows a new model starts with
/// if `seed`.
fn create_model_relations(
    client: &mut SpiClient,
    model: &Model,
    seed: bool,
) -> Result<(), crate::Error> {
    // Seeded before indexes are built, which estimate the tables' sizes.
    let seeds = model.seed_stmt_iter().filter(|_| seed);
    for sql in model
        .create_stmt_iter()
        .chain(seeds)
        .chain(model.create_suggested_index_stmt_iter())
    {
        client.update(sql.as_str(), None, &[])?;
    }
    create_rule_view(client)?;
    grant_model_relations(client, &model.name)?;
    record_dependencies_on_model(client, &model.name)
}

/// Grants the tables and views of model `name` to roles pgcasbin_reader and pgcasbin_writer.
fn grant_model_relations(client: &mut SpiClient, name: &str) -> Result<(), crate::Error> {
    let grant_stmt = client
        .select(&Model::grant_stmt_query(name), Some(1), &[])?
        .first()
        .get_one::<&str>()?;
    if let Some(grant_stmt) = grant_stmt {
        client.update(grant_stmt, None, &[])?;
    }
    Ok(())
}

/// Drops the tables and views of model `name`, whose row of pgcasbin.model is gone.
fn drop_model_relations(client: &mut SpiClient, name: &str) -> Result<(), crate::Error> {
    create_rule_view(client)?;
    client.update(
        &format!("DROP VIEW IF EXISTS {EXTSCHEMA}.rule_{name}"),
        None,
        &[],
    )?;
    let drop_stmt = client
        .select(
            &Model::tables_query(
                name,
                "'DROP TABLE ' || pg_catalog.string_agg(oid::pg_catalog.regclass::text, ', ')",
            ),
            Some(1),
            &[],
        )?
        .first()
        .get_one::<&str>()?;
    if let Some(drop_stmt) = drop_stmt {
        client.update(drop_stmt, None, &[])?;
    }
    Ok(())
}

/// Model `name` compiled from its row of pgcasbin.model, read with `locking_clause`.
fn stored_model(
    client: &mut SpiClient,
    name: &str,
    locking_clause: &str,
) -> Result<Option<Model>, crate::Error> {
    #[allow(deprecated)]
    let stored = client.update(&stored_model_query(locking_clause), Some(1), &[name.into()])?;
    compile_stored(name, stored)
}

/// Model `name` compiled from the row `stored_model_query` selected, if any.
fn compile_stored(name: &str, stored: SpiTupleTable) -> Result<Option<Model>, crate::Error> {
    if stored.is_empty() {
        return Ok(None);
    }
    let (conf, level, wildcard) = stored.first().get_three::<String, i32, String>()?;
    let model = Model::try_new(
        name,
        &conf.unwrap_or_default(),
        level.unwrap_or(DEFAULT_MAX_HIERARCHY_LEVEL),
        wildcard.as_deref(),
    )
    .map_err(|source| crate::Error::Config {
        name: name.to_owned(),
        source,
    })?;
    Ok(Some(model))
}

/// On a logical replication subscriber, creates the tables of a model whose row of pgcasbin.model
/// is replicated, or drops them with it; the subscription copies their rows once refreshed. Its
/// trigger is enabled for replicas only, as create_model and drop_model do this on the primary.
#[pg_trigger(
    sql = "CREATE FUNCTION \"_model_changed\"() RETURNS TRIGGER LANGUAGE c AS 'MODULE_PATHNAME', '@FUNCTION_NAME@';"
)]
fn model_changed<'a>(
    trigger: &'a PgTrigger<'a>,
) -> Result<Option<PgHeapTuple<'a, AllocatedByPostgres>>, crate::Error> {
    let name = |row: PgHeapTuple<'_, AllocatedByPostgres>| {
        let name = row.get_by_name::<String>("name").ok().flatten();
        name.expect("model rows have a name")
    };
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), crate::Error> {
        if let Some(new) = trigger.new() {
            let compiled =
                stored_model(client, &name(new), "")?.expect("the inserted model is stored");
            create_model_relations(client, &compiled, false)
        } else if let Some(old) = trigger.old() {
            drop_model_relations(client, &name(old))
        } else {
            Ok(())
        }
    })?;
    invalidate_model_relcache();
    Ok(None)
}

/// Makes DROP EXTENSION drop model `name`'s tables and views and pgcasbin.rule. They are not
/// members of the extension, so pg_dump dumps them, without this dependency, which refresh_model
/// adds back.
fn record_dependencies_on_model(client: &mut SpiClient, name: &str) -> Result<(), crate::Error> {
    let extension = pg_sys::ObjectAddress {
        classId: pg_sys::ExtensionRelationId,
        objectId: unsafe { pg_sys::get_extension_oid(c"pg_casbin".as_ptr(), false) },
        objectSubId: 0,
    };
    client
        .select(
            &format!(
                "SELECT r.oid FROM ({tables} UNION ALL SELECT pg_catalog.to_regclass($1)
                    UNION ALL SELECT pg_catalog.to_regclass('{EXTSCHEMA}.rule')) r(oid)
                WHERE r.oid IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM pg_catalog.pg_depend d
                    WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.objid = r.oid
                    AND d.refclassid = 'pg_catalog.pg_extension'::pg_catalog.regclass)",
                tables = Model::tables_query(name, "oid::pg_catalog.regclass")
            ),
            None,
            &[format!("{EXTSCHEMA}.rule_{name}").into()],
        )?
        .try_for_each(|row| {
            let relation = pg_sys::ObjectAddress {
                classId: pg_sys::RelationRelationId,
                objectId: row.get::<pg_sys::Oid>(1)?.unwrap_or_default(),
                objectSubId: 0,
            };
            unsafe {
                pg_sys::recordDependencyOn(
                    &relation,
                    &extension,
                    pg_sys::DependencyType::DEPENDENCY_AUTO,
                )
            };
            Ok::<_, pgrx::spi::SpiError>(())
        })?;
    Ok(())
}

/// Makes transactions that change pgcasbin.model run in turn until commit: each rebuilds view
/// pgcasbin.rule from the models it sees, so it must see the ones before it.
fn lock_model_table(client: &mut SpiClient) -> Result<(), crate::Error> {
    client.update(
        &format!("LOCK TABLE {EXTSCHEMA}.model IN SHARE ROW EXCLUSIVE MODE"),
        None,
        &[],
    )?;
    Ok(())
}

/// Creates or replaces view pgcasbin.rule over the views of the models in pgcasbin.model.
fn create_rule_view(client: &mut SpiClient) -> Result<(), crate::Error> {
    let create_stmt = client
        .select(&Model::create_rule_view_query(), Some(1), &[])?
        .first()
        .get_one::<&str>()?
        .expect("an aggregate selects a row");
    client.update(create_stmt, None, &[])?;
    Ok(())
}

/// Drops a model and all of its rules.
#[pg_extern(volatile, security_definer)]
fn drop_model(model: &str) -> Result<(), crate::Error> {
    check_name(model)?;
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), crate::Error> {
        lock_model_table(client)?;
        let deleted = client
            .update(
                &format!("delete from {EXTSCHEMA}.model where name = $1 returning 1"),
                None,
                &[model.into()],
            )?
            .len();
        (deleted > 0).ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
        drop_model_relations(client, model)
    })?;
    invalidate_model_relcache();
    Ok(())
}

/// The tables of model `model`, rule and derived, which a logical replication publication of it
/// lists.
#[pg_extern(
    stable,
    parallel_safe,
    sql = "CREATE FUNCTION \"model_tables\"(\"model\" text) RETURNS SETOF regclass STABLE PARALLEL SAFE STRICT LANGUAGE c AS 'MODULE_PATHNAME', '@FUNCTION_NAME@';"
)]
fn model_tables(model: &str) -> Result<SetOfIterator<'static, pg_sys::Oid>, crate::Error> {
    let tables = pgrx::spi::Spi::connect(|client| {
        let query = format!(
            "{tables} ORDER BY relname",
            tables = Model::tables_query(model, "oid")
        );
        client
            .select(&query, None, &[])?
            .map(|row| row.get::<pg_sys::Oid>(1).map(Option::unwrap_or_default))
            .collect::<Result<Vec<_>, _>>()
    })?;
    Ok(SetOfIterator::new(tables))
}

/// Compiles a model from its stored conf and options with the installed pg_casbin, adds missing
/// materialized tables, re-creates the indexes and statistics derived from it and rebuilds its role
/// closures. Rules are kept.
#[pg_extern(volatile, security_definer)]
fn refresh_model(model: &str) -> Result<(), crate::Error> {
    check_name(model)?;
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), crate::Error> {
        lock_model_table(client)?;
        let compiled = stored_model(client, model, "FOR UPDATE")?
            .ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
        MODELS.with(|cache| cache.borrow_mut().remove(model));
        let drop_stmt = client
            .select(
                compiled.drop_suggested_indexes_query().as_str(),
                Some(1),
                &[],
            )?
            .first()
            .get_one::<&str>()?;
        // A model's tables are its own, not members of the extension, also when an upgrade script
        // refreshes it.
        // SAFETY: Postgres globals, used by this backend's thread only.
        unsafe {
            crate::pg::scope(
                (
                    &raw mut pg_sys::creating_extension,
                    &raw mut pg_sys::CurrentExtensionObject,
                ),
                (false, pg_sys::InvalidOid),
                || {
                    // Adds those an older pg_casbin did not create.
                    let (tables, create_stmts): (Vec<_>, Vec<_>) = compiled
                        .derived_table_iter()
                        .map(|table| (table.to_string(), table.create_stmt()))
                        .unzip();
                    let create_stmt = client
                        .select(
                            "SELECT pg_catalog.string_agg(s, '; ')
                            FROM ROWS FROM (pg_catalog.unnest($1::text[]), pg_catalog.unnest($2::text[])) u(t, s)
                            WHERE pg_catalog.to_regclass(t) IS NULL",
                            Some(1),
                            &[tables.into(), create_stmts.into()],
                        )?
                        .first()
                        .get_one::<&str>()?;
                    [create_stmt, drop_stmt]
                        .into_iter()
                        .flatten()
                        .try_for_each(|stmt| client.update(stmt, None, &[]).map(drop))?;
                    compiled
                        .create_suggested_index_stmt_iter()
                        .try_for_each(|stmt| client.update(&stmt, None, &[]).map(drop))?;
                    client.update(&compiled.create_view_stmt(), None, &[])?;
                    create_rule_view(client)?;
                    grant_model_relations(client, model)?;
                    record_dependencies_on_model(client, model)
                },
            )
        }?;
        crate::roles::refresh(client, model, None)
    })?;
    invalidate_model_relcache();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matcher::Unescape;

    fn ptype(ptype: &str) -> PType {
        ptype.parse().unwrap()
    }

    const RBAC_DOM: &str = "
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

    fn compile(conf: &str, level: i32, wildcard: Option<&str>) -> Result<Model, String> {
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
        assert!(
            c.decision_query(Context::default(), FieldSet::default())
                .contains("not exists")
        );
    }

    #[test]
    fn lists_candidates_of_fields_read_by_rule_comparisons() {
        let c = compile(RBAC_DOM, 10, None).unwrap();
        let candidates = |field| c.candidates(Context::default(), field);
        // r.obj through g2's closure and r.sub through g's in domain $2; only allow rules can
        // allow. r.dom is listed by its equality; g, where it is the domain, is taken as true.
        let obj = candidates(2).unwrap();
        let obj = &obj.list_query;
        assert!(
            obj.starts_with("select listed.v from") && obj.contains("select c.member as v from"),
            "{obj}"
        );
        assert!(
            obj.contains("c.role = p.v2") && obj.contains("p.v4 = 'allow'"),
            "{obj}"
        );
        let dom = candidates(1).unwrap();
        let dom = &dom.list_query;
        assert!(dom.starts_with("select p.v1 from"), "{dom}");
        assert!(candidates(0).unwrap().list_query.contains("c.dom = $2"));
        // The lists are the values allowed when only allow rules decide, except r.dom's.
        assert!((0..3).all(|field| !candidates(field).unwrap().exact));
        let allow = compile(
            &RBAC_DOM.replace(" && !some(where (p.eft == deny))", ""),
            10,
            None,
        )
        .unwrap();
        let exact = |field| allow.candidates(Context::default(), field).unwrap().exact;
        assert!(exact(0) && !exact(1) && exact(2));
        // In g(r.sub, p.sub, r.sub) the domain would compare with the listed field, NULL there.
        let own_domain = compile(
            &RBAC_DOM.replace("g(r.sub, p.sub, r.dom)", "g(r.sub, p.sub, r.sub)"),
            10,
            None,
        )
        .unwrap();
        assert!(own_domain.candidates(Context::default(), 0).is_none());
        // keyMatch lists a pattern without `*`; one with may allow any key.
        let keys = compile(
            &RBAC_DOM.replace("g2(r.obj, p.obj)", "keyMatch(r.obj, p.obj)"),
            10,
            None,
        )
        .unwrap();
        let obj = keys.candidates(Context::default(), 2).unwrap();
        assert!(
            obj.list_query.contains("strpos(p.v2, '*') = 0"),
            "{list_query}",
            list_query = obj.list_query
        );
        assert!(
            obj.open_condition
                .as_deref()
                .unwrap()
                .contains("strpos(p.v2, '*') > 0"),
            "{:?}",
            obj.open_condition
        );
        // Each alternative of a disjunction lists its values, or opens the list when it names
        // none: the parent's alternative, when a rule matches it.
        let or = compile(
            &RBAC_DOM
                .replace("r = sub, dom, obj, act", "r = sub, dom, obj, act, parent")
                .replace(
                    "g2(r.obj, p.obj)",
                    "(r.obj == p.obj || g2(r.obj, p.obj) || (r.parent != \"\" && g2(r.parent, p.obj)))",
                ),
            10,
            None,
        )
        .unwrap();
        let obj = or.candidates(Context::default(), 2).unwrap();
        assert!(
            obj.list_query.starts_with("select p.v2 from")
                && obj.list_query.contains(" union all select listed.v from"),
            "{list_query}",
            list_query = obj.list_query
        );
        let open = obj.open_condition.as_deref().unwrap();
        assert!(
            open.contains("($5 <> '')") && !open.contains("$3"),
            "{open}"
        );
        // An alternative reading the field other than by naming values may allow any value once
        // a rule matches the rest of the matcher.
        let any = compile(
            &RBAC_DOM.replace("g2(r.obj, p.obj)", "(g2(r.obj, p.obj) || r.obj != \"x\")"),
            10,
            None,
        )
        .unwrap();
        let open = any
            .candidates(Context::default(), 2)
            .unwrap()
            .open_condition
            .clone()
            .unwrap();
        assert!(
            open.contains("($4 = p.v3)") && !open.contains("$3"),
            "{open}"
        );
        // Without a deny, a deny-override model allows what no rule names.
        let deny = compile(
            &RBAC_DOM.replace(
                "some(where (p.eft == allow)) && !some(where (p.eft == deny))",
                "!some(where (p.eft == deny))",
            ),
            10,
            None,
        )
        .unwrap();
        assert!(deny.candidates(Context::default(), 2).is_none());
    }

    #[test]
    fn drops_alternatives_a_role_call_implies() {
        let either = compile(
            &RBAC_DOM.replace(
                "g2(r.obj, p.obj)",
                "(keyMatch(r.obj, p.obj) || g2(r.obj, p.obj))",
            ),
            10,
            None,
        )
        .unwrap();
        let decision_query = either.decision_query(Context::default(), FieldSet::ALL);
        assert!(
            decision_query.contains("p.v2 = any (array(select $3")
                && !decision_query.contains("$3 = p.v2"),
            "{decision_query}"
        );
    }

    #[test]
    fn compiles_tenant_model() {
        let c = compile(TENANT, 10, Some("*")).unwrap();
        assert_eq!(c.effects, [Effect::Priority]);
        let decision_query = c.decision_query(Context::default(), FieldSet::default());
        assert_eq!(
            c.ptypes().map(|t| t.to_string()).collect::<Vec<_>>(),
            ["p", "g"]
        );
        assert_eq!(c.field_names(ptype("p")).unwrap().len(), 6);
        assert!(decision_query.contains("c.dom in ($2, '*')"));
        assert!(
            decision_query.contains("(p.v1 = any(array[$2, '*']::text[]))"),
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

    #[test]
    fn unescapes_casbin_identifiers() {
        assert_eq!(
            "|| r_sub == \"root\" && p2_eft".to_unescaped(),
            "|| r.sub == \"root\" && p2.eft"
        );
        assert_eq!(
            "priority(p_eft) || deny_x".to_unescaped(),
            "priority(p.eft) || deny_x"
        );
    }

    const RBAC: &str = "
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

    /// Every assertion of a parsed model as (section, key, value, tokens), sorted.
    fn assertions(conf: &str) -> Vec<(String, String, String, Vec<String>)> {
        let m = pollster::block_on(casbin::DefaultModel::from_str(conf)).unwrap();
        let mut out: Vec<_> = m
            .get_model()
            .iter()
            .flat_map(|(section, map)| {
                map.iter().map(move |(key, a)| {
                    (
                        section.clone(),
                        key.clone(),
                        a.value.clone(),
                        a.tokens.clone(),
                    )
                })
            })
            .collect();
        out.sort();
        out
    }

    fn row(
        section: &str,
        key: &str,
        value: &str,
        tokens: &[&str],
    ) -> (String, String, String, Vec<String>) {
        (
            section.into(),
            key.into(),
            value.into(),
            tokens.iter().map(ToString::to_string).collect(),
        )
    }

    /// casbin-rs keeps r/p definitions as written and lists their fields as tokens; it escapes
    /// `r.x`/`p.x` to `r_x`/`p_x` in g, e and m.
    #[test]
    fn casbin_parses_rbac() {
        assert_eq!(
            assertions(RBAC),
            [
                row("e", "e", "some(where (p_eft == allow))", &[]),
                row("g", "g", "_, _", &[]),
                row(
                    "m",
                    "m",
                    "g(r_sub, p_sub) && r_obj == p_obj && r_act == p_act",
                    &[]
                ),
                row("p", "p", "sub, obj, act", &["p_sub", "p_obj", "p_act"]),
                row("r", "r", "sub, obj, act", &["r_sub", "r_obj", "r_act"]),
            ]
        );
    }

    /// Trailing comments are stripped.
    #[test]
    fn casbin_parses_tenant_model() {
        assert_eq!(
            assertions(TENANT_COMMENTED),
            [
                row("e", "e", "priority(p_eft) || deny", &[]),
                row("g", "g", "_, _, _", &[]),
                row(
                    "m",
                    "m",
                    "(r_tenant == p_tenant || p_tenant == \"*\") && keyMatch(r_obj, p_obj) && g(r_sub, p_sub, r_tenant)",
                    &[]
                ),
                row(
                    "p",
                    "p",
                    "sub, tenant, obj, act, eft, priority",
                    &["p_sub", "p_tenant", "p_obj", "p_act", "p_eft", "p_priority"]
                ),
                row(
                    "r",
                    "r",
                    "sub, tenant, obj, act",
                    &["r_sub", "r_tenant", "r_obj", "r_act"]
                ),
            ]
        );
    }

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

    #[test]
    fn model_from_tenant_model() {
        let m = compile(TENANT_COMMENTED, 10, None).unwrap();
        assert_eq!(m.requests, [["sub", "tenant", "obj", "act"]]);
        assert_eq!(m.policies[0].len(), 6);
        assert_eq!(m.roles, [RoleDefinition::GroupingWithDomain]);
        assert_eq!(m.effects, [Effect::Priority]);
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

    #[test]
    fn reads_extra_columns_after_definitions() {
        let conf = RBAC_DOM
            .replace(
                "p = sub, dom, obj, act, eft\n",
                "p = sub, dom, obj, act, eft\n#[pg_casbin.extra_columns] product text not null\n",
            )
            .replace(
                "g2 = _, _\n",
                "g2 = _, _\n  #[pg_casbin.extra_columns]  created_at timestamptz default now()\n",
            );
        let m = compile(&conf, 10, None).unwrap();
        assert_eq!(
            m.extra_columns,
            HashMap::from([
                (
                    ptype("g2"),
                    "created_at timestamptz default now()".to_owned()
                ),
                (ptype("p"), "product text not null".to_owned())
            ])
        );
        // Casbin skips them as comments.
        assert_eq!(assertions(&conf), assertions(RBAC_DOM));
        let err = |conf: String| compile(&conf, 10, None).err().unwrap();
        assert!(
            err(RBAC.replace(
                "[policy_definition]\n",
                "[policy_definition]\n#[pg_casbin.extra_columns] x text\n"
            ))
            .contains("must follow a policy or role definition")
        );
        assert!(
            err(RBAC.replace("m = g(", "#[pg_casbin.extra_columns] x text\nm = g("))
                .contains("must follow a policy or role definition")
        );
        assert!(
            err(RBAC.replace(
                "g = _, _\n",
                "g = _, _\n#[pg_casbin.extra_columns] x text\n#[pg_casbin.extra_columns] y text\n"
            ))
            .contains("given twice for g")
        );
        assert!(
            err(RBAC.replace("g = _, _\n", "g = _, _\n#[pg_casbin.extra_column] x text\n"))
                .contains("unknown pg_casbin directive")
        );
        assert!(
            err(RBAC.replace(
                "p = sub, obj, act\n",
                "p = sub, obj, act\np3 = sub\n#[pg_casbin.extra_columns] x text\n"
            ))
            .contains("follows p3, which Casbin does not load")
        );
        // Matchers read fields only.
        let conf = RBAC.replace(
            "p = sub, obj, act\n",
            "p = sub, obj, act\n#[pg_casbin.extra_columns] x text\n",
        );
        assert!(compile(&conf.replace("r.act == p.act", "r.act == p.x"), 10, None).is_err());
    }

    #[test]
    fn reads_constraints_of_role_definitions() {
        let tree = |conf: &str| compile(conf, 10, None).map(|m| m.role_flags);
        let conf = RBAC_DOM.replace("g2 = _, _\n", "g2 = _, _\n#[pg_casbin.constraints] tree\n");
        assert_eq!(
            tree(&conf).unwrap(),
            BTreeMap::from([(Key::new(2), RoleFlags::TREE)])
        );
        // Casbin skips them as comments.
        assert_eq!(assertions(&conf), assertions(RBAC_DOM));
        let err = |conf: String| tree(&conf).err().unwrap();
        assert!(
            err(RBAC_DOM.replace(
                "p = sub, dom, obj, act, eft\n",
                "p = sub, dom, obj, act, eft\n#[pg_casbin.constraints] tree\n"
            ))
            .contains("must follow a role definition")
        );
        assert!(
            err(RBAC_DOM.replace("g2 = _, _\n", "g2 = _, _\n#[pg_casbin.constraints] dag\n"))
                .contains("unknown constraint dag of g2")
        );
        assert!(
            err(RBAC_DOM.replace(
                "g2 = _, _\n",
                "g2 = _, _\n#[pg_casbin.constraints] tree\n#[pg_casbin.constraints] tree\n"
            ))
            .contains("given twice for g2")
        );
    }

    #[test]
    fn reads_hints_of_role_definitions() {
        let conf = RBAC_DOM.replace(
            "g2 = _, _\n",
            "g2 = _, _\n#[pg_casbin.constraints] tree\n#[pg_casbin.hints] leafy\n",
        );
        let m = compile(&conf, 10, None).unwrap();
        assert_eq!(
            m.role_flags(Key::new(2)),
            RoleFlags::TREE | RoleFlags::LEAFY
        );
        assert!(m.is_tree(Key::new(2)) && !m.is_leafy(Key::new(1)));
        assert_eq!(assertions(&conf), assertions(RBAC_DOM));
        let err = |conf: String| compile(&conf, 10, None).err().unwrap();
        assert!(
            err(RBAC_DOM.replace("g2 = _, _\n", "g2 = _, _\n#[pg_casbin.hints] wide\n"))
                .contains("unknown hint wide of g2")
        );
        assert!(
            err(RBAC_DOM.replace("g2 = _, _\n", "g2 = _, _\n#[pg_casbin.hints] deep\n"))
                .contains("hint deep of g2 needs #[pg_casbin.constraints] tree")
        );
        let deep = compile(
            &conf.replace("#[pg_casbin.hints] leafy", "#[pg_casbin.hints] leafy, deep"),
            10,
            None,
        )
        .unwrap();
        assert!(deep.is_deep(Key::new(2)) && deep.is_leafy(Key::new(2)));
        assert!(
            err(RBAC_DOM.replace(
                "p = sub, dom, obj, act, eft\n",
                "p = sub, dom, obj, act, eft\n#[pg_casbin.hints] leafy\n"
            ))
            .contains("must follow a role definition")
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
                    decision_queries.sort_by_key(|&(e, rules, correlated)| {
                        (format!("{e:?}"), rules, correlated)
                    });
                    (m.r, m.p, decision_queries)
                })
                .collect::<Vec<_>>()
        };
        use Effect::{Allow, DenyOverride};
        // Creating the model compiles two decision queries per matcher, which validates it: with no
        // request field correlated, and with every one.
        let (fixed, all) = (FieldSet::default(), FieldSet::ALL);
        let (r, r2) = (Key::new(1), Key::new(2));
        let (p, p2, p3) = (Key::new(1), Key::new(2), Key::new(3));
        assert_eq!(
            compiled(),
            [
                (
                    Some(r),
                    Some(p),
                    vec![(Allow, Some(p), fixed), (Allow, Some(p), all)]
                ),
                (
                    Some(r2),
                    Some(p2),
                    vec![(Allow, Some(p2), fixed), (Allow, Some(p2), all)]
                ),
                // m3 reads no p field: evaluated once against an empty rule, whatever the p.
                (
                    Some(r),
                    None,
                    vec![(Allow, None, fixed), (Allow, None, all)]
                ),
                (
                    Some(r),
                    None,
                    vec![(Allow, None, fixed), (Allow, None, all)]
                ),
            ]
        );
        let decision_query = |enforce_context: &str| {
            let enforce_context = m
                .context(
                    "",
                    ["r", "p", "e", "m"].map(|s| context_part(enforce_context, s)),
                )
                .unwrap();
            m.decision_query(enforce_context, FieldSet::default())
                .to_string()
        };
        assert_eq!(decision_query("r p2 e m3"), decision_query("r p3 e m3"));
        assert!(!decision_query("r p e m3").contains("rule_test"));
        assert!(decision_query("r p3 e m4").contains("pgcasbin.rule_test__p3 "));
        assert!(!decision_query("r p2 e m4").contains("rule_test"));
        assert_eq!(decision_query("r p2 e2 m3"), "select true");
        assert!(decision_query("r2 p2 e m2").contains("pgcasbin.rule_test__p2 "));
        assert!(decision_query("r2 p2 e m2").contains("($1 = p.v0)"));
        // The eft field of the context's policy definition decides.
        assert!(decision_query("r2 p2 e2 m2").contains("p.v2 = 'deny'"));
        // Others are compiled on first use; contexts differing in an unread p share one.
        let m4 = &compiled()[3].2;
        assert_eq!(
            m4,
            &[
                (Allow, None, fixed),
                (Allow, None, all),
                (Allow, Some(p3), fixed)
            ]
        );
        assert_eq!(
            compiled()[2].2,
            [
                (Allow, None, fixed),
                (Allow, None, all),
                (DenyOverride, None, fixed)
            ],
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

    #[test]
    fn model_cache_drops_the_least_recently_used() {
        let model = || Rc::new(compile(RBAC, 10, None).unwrap());
        let mut cache = ModelCache::default();
        for i in 0..3 {
            cache.insert(&format!("m{i}"), model(), 3);
        }
        assert!(cache.get("m0").is_some());
        cache.insert("new", model(), 3);
        assert_eq!(cache.models.len(), 3);
        assert!(cache.get("m0").is_some(), "used recently");
        assert!(cache.get("m1").is_none(), "least recently used");
        assert!(cache.get("new").is_some());
        // A lowered capacity drops models down to it at the next insert.
        cache.insert("newer", model(), 2);
        assert_eq!(cache.models.len(), 2);
    }

    #[test]
    fn model_names() {
        assert!(check_name("docs_v2").is_ok());
        for bad in ["", "Docs", "a__b", "a_", "1a", "a-b"] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
    }
}
