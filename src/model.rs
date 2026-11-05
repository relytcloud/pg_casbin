//! Casbin models as pg_casbin supports them: read from casbin-rs's `DefaultModel`, compiled to SQL
//! over per-model rule tables and role-closure partitions (see `ddl`, `decision`, `matcher`), and managed
//! by pgcasbin.create_model/drop_model, which run as the extension owner (execute revoked
//! from public).

use crate::EXTSCHEMA;
use crate::matcher::{self, Unescape};
use crate::pg::UnwrapOrPgError;
use casbin::Model as _;
use itertools::Itertools;
use pgrx::prelude::*;
use pgrx::spi::SpiClient;
use pgrx::{GucContext, GucFlags, GucRegistry, GucSetting};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fmt;
use std::rc::Rc;

/// `pgcasbin.model_cache_size`: compiled models each backend keeps.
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

/// Fields per rule at most, columns v0..v5 of Casbin's SQL adapters and of the pgcasbin.rule view.
pub const RULE_COLUMNS: usize = 6;

/// Why a model config, with its options, cannot be compiled.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("{0}")]
    Casbin(#[from] casbin::Error),
    #[error("missing definition \"{0}\"")]
    MissingDefinition(String),
    #[error("section {0} has more than {MAX_DEFINITIONS} definitions")]
    TooManyDefinitions(String),
    #[error("policy definition {name} has {count} fields, at most {max} are supported", max = RULE_COLUMNS)]
    TooManyPolicyFields { name: String, count: usize },
    #[error("policy definition {name} has field \"{field}\" twice")]
    DuplicatePolicyField { name: String, field: String },
    #[error("policy definition {name} has field \"id\", the column of insertion order")]
    ReservedPolicyField { name: String },
    #[error("unknown pg_casbin directive: {0}")]
    UnknownDirective(String),
    #[error("{EXTRA_COLUMNS} must follow a policy or role definition: {0}")]
    MisplacedExtraColumns(String),
    #[error("{EXTRA_COLUMNS} given twice for {0}")]
    DuplicateExtraColumns(String),
    #[error("{EXTRA_COLUMNS} follows {0}, which Casbin does not load")]
    ExtraColumnsOfUnloadedDefinition(String),
    #[error("role definition {name} \"{value}\" is not supported")]
    UnsupportedRoleDefinition { name: String, value: String },
    #[error("policy effect {0} is not supported")]
    UnsupportedEffect(String),
    #[error("subjectPriority requires role definition g")]
    SubjectPriorityWithoutRoles,
    #[error("max_hierarchy_level must be at least 1")]
    MaxHierarchyLevel,
    #[error("role_domain_wildcard requires a role definition with a domain")]
    WildcardWithoutDomain,
    #[error(transparent)]
    Matcher(#[from] matcher::Error),
}

/// A Casbin model config, stored in pgcasbin.model with pg_casbin's options and the SQL compiled
/// for it:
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
/// Every section may hold several definitions, numbered consecutively as Casbin loads them (`p`,
/// `p2`, `p3`, ...); an enforce `Context` picks one r, p, e and m.
pub struct Model {
    // Config sections, in order r, p, g, e, m.
    /// `r`, `r2`, ...: request field names.
    ///
    /// `r = sub, obj, act` get `.requests = [["sub", "obj", "act"]]`
    pub requests: Vec<Vec<String>>,
    /// `p`, `p2`, ...: policy field names.
    ///
    /// `p = sub, obj, act` get `.policies = [["sub", "obj", "act"]]`
    pub policies: Vec<Vec<String>>,
    /// `g`, `g2`, ...
    ///
    /// `g = _, _` and `g2 = _, _, _` get `.roles = [Grouping, GroupingWithDomain]`
    roles: Vec<RoleDefinition>,
    /// `e = some(where (p.eft == allow))` get `.effects = [Allow]`
    pub effects: Vec<Effect>,
    /// `m`, `m2`, ..., with the SQL compiled for them.
    pub matchers: Vec<Matcher>,

    // Options passed to pgcasbin.create_model.
    /// The model's name, part of its table names: `pgcasbin.rule_{name}__p`.
    pub name: String,
    /// Role links followed at most.
    pub max_hierarchy_level: i32,
    /// Role links in this domain apply in every domain.
    role_domain_wildcard: Option<String>,

    /// Column definitions the rule tables have besides the fields, by rule type, from
    /// `#[pg_casbin.extra_columns]` lines: see `extra_columns`.
    pub extra_columns: HashMap<String, String>,

    // Per-backend state, not stored in pgcasbin.model.
    /// `checks`, each prepared on first `enforce()` in its context.
    pub prepared_checks: RefCell<HashMap<Context, Rc<spi::OwnedPreparedStatement>>>,
    /// Statements of closure maintenance, prepared on first use; see `ivm`.
    pub ivm_plans: RefCell<HashMap<String, Rc<spi::OwnedPreparedStatement>>>,
}

/// A role definition: `g = _, _` links a member to a role; `g = _, _, _` scopes the link to a
/// domain. Stored like a rule with fields member, role[, dom].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoleDefinition {
    Grouping,
    GroupingWithDomain,
}

/// The policy effects Casbin defines (casbin-go has all five, casbin-rs the first four), parsed
/// from and printed as written in a model config.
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

    const fn as_str(self) -> &'static str {
        match self {
            RoleDefinition::Grouping => "_, _",
            RoleDefinition::GroupingWithDomain => "_, _, _",
        }
    }
}

/// Parses a role definition's value, e.g. `_, _`; the caller names the definition in errors.
impl std::str::FromStr for RoleDefinition {
    type Err = ();

    fn from_str(value: &str) -> Result<RoleDefinition, ()> {
        // At most three `_`s, so four parts are enough.
        let parts = value.split(',').map(str::trim).take(4);
        match parts.clone().all(|p| p == "_").then(|| parts.count()) {
            Some(2) => Ok(RoleDefinition::Grouping),
            Some(3) => Ok(RoleDefinition::GroupingWithDomain),
            _ => Err(()),
        }
    }
}

/// Prints the role definition's value, e.g. `_, _`.
impl fmt::Display for RoleDefinition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A matcher and the checks compiled for it.
///
/// `m = g(r.sub, p.sub) && r.obj == p.obj` get `Matcher { expr: "g(r_sub, p_sub) && r_obj ==
/// p_obj", r: Some(0), p: Some(0), bindable: true, .. }`
pub struct Matcher {
    /// As escaped by casbin-rs; see `matcher::parse`.
    pub expr: String,
    /// The request definition whose fields it reads: Casbin binds only the enforce context's.
    pub r: Option<u8>,
    /// The policy definition whose fields it reads.
    pub p: Option<u8>,
    /// False when it reads fields of two request or two policy definitions, which no context
    /// binds.
    pub bindable: bool,
    /// `compile_check_query()` by effect, the policy definition whose rules it evaluates (see
    /// `rules`) and the request fields varying per row, compiled on first use; run by
    /// `enforce()` and inlined by the planner hook.
    pub checks: RefCell<Checks>,
    /// `compile_candidates_query()` by effect, the policy definition whose rules it evaluates and
    /// the request field, compiled on first use; None where they cannot be listed.
    pub candidates: RefCell<Candidates>,
}

/// Compiled checks by effect, the policy definition whose rules they evaluate and the request
/// fields varying per row.
type Checks = HashMap<(Effect, Option<u8>, u8), Rc<str>>;

/// Compiled candidate lists by effect, the policy definition whose rules they evaluate and the
/// request field; None where they cannot be listed.
type Candidates = HashMap<(Effect, Option<u8>, usize), Option<Rc<str>>>;

impl Matcher {
    /// The policy definition whose rules the matcher is evaluated against in a context with
    /// policy definition `p`: casbin-go evaluates it once against an empty rule (None) unless it
    /// mentions `p_` (`p2_`, ...).
    pub fn rules(&self, p: u8) -> Option<u8> {
        self.expr
            .contains(&format!("{}_", key("p", p)))
            .then_some(p)
    }
}

/// The definitions one enforce() call uses, by index (`r2` is `r: 1`), like Casbin's
/// EnforceContext.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Context {
    pub r: u8,
    pub p: u8,
    pub e: u8,
    pub m: u8,
}

/// `r2, p, e, m2`
impl fmt::Display for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Context { r, p, e, m } = *self;
        let (r, p, e, m) = (key("r", r), key("p", p), key("e", e), key("m", m));
        write!(f, "{r}, {p}, {e}, {m}")
    }
}

/// `g`, `g2`, `g3`, ... for index 0, 1, 2, ...
pub fn key(prefix: &str, i: impl Into<usize>) -> String {
    let i = i.into();
    if i == 0 {
        prefix.to_owned()
    } else {
        format!("{prefix}{}", i + 1)
    }
}

/// The index of a definition with this number suffix: 0 for `""`, 1 for `"2"`, ...; None for
/// `"1"`, which Casbin never loads.
fn index(suffix: &str) -> Option<u8> {
    match suffix {
        "" => Some(0),
        n => n
            .parse::<usize>()
            .ok()
            .filter(|&i| i >= 2 && i.to_string() == n)
            .and_then(|i| u8::try_from(i - 1).ok()),
    }
}

/// The comment line declaring extra columns of a rule table.
const EXTRA_COLUMNS: &str = "#[pg_casbin.extra_columns]";

/// The `#[pg_casbin.extra_columns]` lines of a model config, by the policy or role definition each
/// follows; Casbin skips them as comments. Columns are SQL column definitions:
///
/// ```text
/// [policy_definition]
/// p = sub, obj, act
/// #[pg_casbin.extra_columns] product text not null, created_at timestamptz default now()
/// ```
///
/// gives `{"p": "product text not null, created_at timestamptz default now()"}`.
fn extra_columns(conf: &str) -> Result<HashMap<String, String>, Error> {
    let mut columns = HashMap::new();
    let (mut section, mut key) = ("", None);
    for line in conf.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            (section, key) = (name, None);
        } else if line.starts_with("#[pg_casbin.") {
            let sql = line
                .strip_prefix(EXTRA_COLUMNS)
                .ok_or_else(|| Error::UnknownDirective(line.to_owned()))?;
            let key: &str = key
                .filter(|_| matches!(section, "policy_definition" | "role_definition"))
                .ok_or_else(|| Error::MisplacedExtraColumns(line.to_owned()))?;
            if columns
                .insert(key.to_owned(), sql.trim().to_owned())
                .is_some()
            {
                return Err(Error::DuplicateExtraColumns(key.to_owned()));
            }
        } else if !line.starts_with(['#', ';'])
            && let Some((name, _)) = line.split_once('=')
        {
            key = Some(name.trim());
        }
    }
    Ok(columns)
}

/// Definitions per section: a `Context` holds their indexes as u8.
const MAX_DEFINITIONS: usize = u8::MAX as usize + 1;

impl Model {
    /// Parses a Casbin model config and compiles it.
    fn new(
        name: &str,
        conf: &str,
        max_hierarchy_level: i32,
        role_domain_wildcard: Option<&str>,
    ) -> Result<Model, Error> {
        if max_hierarchy_level < 1 {
            return Err(Error::MaxHierarchyLevel);
        }
        let m = pollster::block_on(casbin::DefaultModel::from_str(conf))?;
        let sections = m.get_model();
        for (sec, d) in sections {
            if d.len() > MAX_DEFINITIONS {
                return Err(Error::TooManyDefinitions(sec.clone()));
            }
        }
        // The values of definitions `sec`, `sec2`, ...: casbin-rs loads them until the first
        // missing number.
        let definitions = |sec: &str| -> Vec<(String, &str)> {
            sections.get(sec).map_or(vec![], |d| {
                (0..d.len())
                    .map(|i| (key(sec, i), d[&key(sec, i)].value.as_str()))
                    .collect()
            })
        };
        // Like Casbin, a model needs r, p, e and m; numbered ones are optional.
        let required = |sec: &str| -> Result<Vec<(String, &str)>, Error> {
            let d = definitions(sec);
            (!d.is_empty())
                .then_some(d)
                .ok_or_else(|| Error::MissingDefinition(sec.to_owned()))
        };
        let field_names = |value: &str| -> Vec<String> {
            value.split(',').map(|f| f.trim().to_owned()).collect()
        };

        let requests = required("r")?
            .into_iter()
            .map(|(_, value)| field_names(value))
            .collect();
        let policies = required("p")?
            .into_iter()
            .map(|(name, value)| {
                let fields = field_names(value);
                if fields.len() > RULE_COLUMNS {
                    return Err(Error::TooManyPolicyFields {
                        name,
                        count: fields.len(),
                    });
                }
                if let Some(field) = fields.iter().duplicates().next() {
                    let field = field.clone();
                    return Err(Error::DuplicatePolicyField { name, field });
                }
                if fields.iter().any(|f| f == "id") {
                    return Err(Error::ReservedPolicyField { name });
                }
                Ok(fields)
            })
            .collect::<Result<Vec<_>, _>>()?;

        let roles = definitions("g")
            .into_iter()
            .map(|(name, value)| {
                value
                    .parse::<RoleDefinition>()
                    .map_err(|()| Error::UnsupportedRoleDefinition {
                        name,
                        value: value.to_owned(),
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let effects = required("e")?
            .into_iter()
            .map(|(_, value)| {
                let e = value.trim().unescaped();
                e.parse::<Effect>().map_err(|_| Error::UnsupportedEffect(e))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if effects.contains(&Effect::SubjectPriority) && roles.is_empty() {
            return Err(Error::SubjectPriorityWithoutRoles);
        }

        let matchers = required("m")?
            .into_iter()
            .map(|(_, value)| Matcher {
                expr: value.to_owned(),
                r: None,
                p: None,
                bindable: false,
                checks: RefCell::default(),
                candidates: RefCell::default(),
            })
            .collect();
        if role_domain_wildcard.is_some() && !roles.iter().any(|r| r.has_domain()) {
            return Err(Error::WildcardWithoutDomain);
        }
        let extra_columns = extra_columns(conf)?;
        let mut m = Model {
            requests,
            policies,
            roles,
            effects,
            matchers,
            name: name.to_owned(),
            max_hierarchy_level,
            role_domain_wildcard: role_domain_wildcard.map(str::to_owned),
            extra_columns,
            prepared_checks: RefCell::default(),
            ivm_plans: RefCell::default(),
        };
        if let Some(ptype) = m.extra_columns.keys().find(|t| m.field_names(t).is_none()) {
            return Err(Error::ExtraColumnsOfUnloadedDefinition(ptype.clone()));
        }
        for i in 0..m.matchers.len() {
            let (rs, ps) = m.definitions_read(&matcher::parse(&m.matchers[i].expr)?);
            if let ([] | [_], [] | [_]) = (&rs[..], &ps[..]) {
                let matcher = &mut m.matchers[i];
                (matcher.r, matcher.p) = (rs.first().copied(), ps.first().copied());
                matcher.bindable = true;
                // Validates the matcher: its other checks differ only in effect, rules and which
                // role calls join closures.
                let matcher = &m.matchers[i];
                m.compiled_check(matcher, m.effects[0], matcher.p, 0)?;
                m.compiled_check(matcher, m.effects[0], matcher.p, u8::MAX)?;
            }
        }
        Ok(m)
    }

    /// The check of `matcher` with `effect` over the rules of policy definition `rules`, for
    /// request fields varying per row as marked in `varying_rindex_bitmap`, compiled on first use.
    fn compiled_check(
        &self,
        matcher: &Matcher,
        effect: Effect,
        rules: Option<u8>,
        varying_rindex_bitmap: u8,
    ) -> Result<Rc<str>, Error> {
        let key = (effect, rules, varying_rindex_bitmap);
        if let Some(sql) = matcher.checks.borrow().get(&key) {
            return Ok(sql.clone());
        }
        let sql: Rc<str> = self
            .compile_check_query(matcher, effect, rules, varying_rindex_bitmap)?
            .into();
        matcher.checks.borrow_mut().insert(key, sql.clone());
        Ok(sql)
    }

    /// The r and p definitions (by index) whose fields matcher `root` reads.
    fn definitions_read(&self, root: &rhai::Expr) -> (Vec<u8>, Vec<u8>) {
        let (mut rs, mut ps) = (vec![], vec![]);
        matcher::walk(root, &mut |e| {
            if let rhai::Expr::Variable(v, _, _) = e
                && let Some((sec, i, _)) = self.field_of(v.1.as_str())
            {
                let read = if sec == 'r' { &mut rs } else { &mut ps };
                if !read.contains(&i) {
                    read.push(i);
                }
            }
        });
        (rs, ps)
    }

    /// The definition and field an escaped matcher variable names: `p2_obj` with
    /// `p2 = sub, obj` is `('p', 1, 1)`.
    pub fn field_of(&self, variable: &str) -> Option<(char, u8, usize)> {
        let (prefix, field) = variable.split_once('_')?;
        let (sec, defs) = match prefix.chars().next()? {
            'r' => ('r', &self.requests),
            'p' => ('p', &self.policies),
            _ => return None,
        };
        let i = index(&prefix[1..])?;
        let j = defs.get(usize::from(i))?.iter().position(|f| f == field)?;
        Some((sec, i, j))
    }

    /// The context an enforce() call names: definitions `r{context}`, `p{context}`, ... unless
    /// named by `r`, `p`, `e` or `m` themselves.
    pub fn context(&self, context: &str, [r, p, e, m]: [&str; 4]) -> Result<Context, crate::Error> {
        let definition = |sec: &str, name: &str, n: usize| {
            let name = if name.is_empty() {
                format!("{sec}{context}")
            } else {
                name.to_owned()
            };
            name.strip_prefix(sec)
                .and_then(index)
                .filter(|&i| usize::from(i) < n)
                .ok_or_else(|| crate::Error::UnknownDefinition {
                    model: self.name.clone(),
                    name,
                })
        };
        let ctx = Context {
            r: definition("r", r, self.requests.len())?,
            p: definition("p", p, self.policies.len())?,
            e: definition("e", e, self.effects.len())?,
            m: definition("m", m, self.matchers.len())?,
        };
        let matcher = &self.matchers[usize::from(ctx.m)];
        if !matcher.bindable
            || matcher.r.is_some_and(|r| r != ctx.r)
            || matcher.p.is_some_and(|p| p != ctx.p)
        {
            let mut unbound = String::new();
            let root = matcher::parse(&matcher.expr).expect("compiled matcher parses");
            matcher::walk(&root, &mut |x| {
                if let rhai::Expr::Variable(v, _, _) = x
                    && let Some((sec, i, _)) = self.field_of(v.1.as_str())
                    && i != if sec == 'r' { ctx.r } else { ctx.p }
                    && unbound.is_empty()
                {
                    unbound = v.1.unescaped();
                }
            });
            return Err(crate::Error::UnboundMatcherField {
                model: self.name.clone(),
                context: ctx.to_string(),
                field: unbound,
            });
        }
        Ok(ctx)
    }

    /// The check of context `ctx`, which `context()` returned, for request fields varying per row
    /// as marked in `varying_rindex_bitmap`.
    pub fn check(&self, ctx: Context, varying_rindex_bitmap: u8) -> Rc<str> {
        let m = &self.matchers[usize::from(ctx.m)];
        self.compiled_check(
            m,
            self.effects[usize::from(ctx.e)],
            m.rules(ctx.p),
            varying_rindex_bitmap,
        )
        .expect("a bindable matcher compiles with every effect and rules")
    }

    /// The values request field `field` may take to be allowed in context `ctx`, given the other
    /// fields as $1..$n (see `compile_candidates_query`); None if they cannot be listed.
    pub fn candidates(&self, ctx: Context, field: usize) -> Option<Rc<str>> {
        let m = &self.matchers[usize::from(ctx.m)];
        let (effect, rules) = (self.effects[usize::from(ctx.e)], m.rules(ctx.p));
        let key = (effect, rules, field);
        if let Some(sql) = m.candidates.borrow().get(&key) {
            return sql.clone();
        }
        let sql = self
            .compile_candidates_query(m, effect, rules, field)
            .expect("a bindable matcher compiles")
            .map(Rc::from);
        m.candidates.borrow_mut().insert(key, sql.clone());
        sql
    }

    /// The model `name` from this backend's cache, compiled from pgcasbin.model on first use; None
    /// if there is no such model.
    pub fn new_from_cached(name: &str) -> Result<Option<Rc<Self>>, crate::Error> {
        // Drops the cached models if pgcasbin.model changed.
        let _ = model_relid_and_owner();
        if let Some(m) = MODELS.with(|m| m.borrow_mut().get(name)) {
            return Ok(Some(m));
        }
        let m = Spi::connect(|client| -> Result<Option<Model>, crate::Error> {
            #[allow(deprecated)]
            let t = client.select(&stored_model_query(""), Some(1), &[name.into()])?;
            if t.is_empty() {
                return Ok(None);
            }
            let row = t.first();
            let (conf, level, wildcard) = row.get_three::<String, i32, String>()?;
            let m = Model::new(
                name,
                &conf.unwrap_or_default(),
                level.unwrap_or(10),
                wildcard.as_deref(),
            )
            .map_err(|source| crate::Error::Config {
                name: name.to_owned(),
                source,
            })?;
            Ok(Some(m))
        })?;
        let Some(m) = m else {
            return Ok(None);
        };
        let m = Rc::new(m);
        let capacity = usize::try_from(MODEL_CACHE_SIZE.get()).unwrap_or(1);
        MODELS.with(|ms| ms.borrow_mut().insert(name, m.clone(), capacity));
        Ok(Some(m))
    }

    pub fn role(&self, gtype: &str) -> Option<RoleDefinition> {
        self.roles
            .get(usize::from(index(gtype.strip_prefix('g')?)?))
            .copied()
    }

    /// Policy definition `ptype` (`p`, `p2`, ...)'s field names.
    fn policy(&self, ptype: &str) -> Option<&Vec<String>> {
        self.policies
            .get(usize::from(index(ptype.strip_prefix('p')?)?))
    }

    /// Role definitions with their names (`g`, `g2`, ...).
    pub fn role_types(&self) -> impl Iterator<Item = (String, RoleDefinition)> + '_ {
        self.roles
            .iter()
            .enumerate()
            .map(|(i, r)| (key("g", i), *r))
    }

    /// The rule columns, as (rule type, column), whose values role definition `gtype` keeps
    /// reflexive closure rows for: those a matcher compares with a request field in a top-level
    /// role call, which joins the closure when that field varies per row.
    pub fn reflexive_columns(&self, gtype: &str) -> Vec<(String, usize)> {
        self.matchers
            .iter()
            .filter(|m| m.bindable)
            .filter_map(|m| Some((m, m.p?, matcher::parse(&m.expr).ok()?)))
            .flat_map(|(m, p, root)| {
                let bound = matcher::Bound {
                    model: self,
                    r: m.r,
                    p: m.p,
                };
                matcher::conjuncts(&root)
                    .into_iter()
                    .filter_map(|term| bound.role_join(term))
                    .filter(|(f, _, _)| f.name == gtype)
                    .map(|(_, _, j)| (key("p", p), j))
                    .collect::<Vec<_>>()
            })
            .unique()
            .collect()
    }

    /// Rule types: the policy definitions followed by the role definitions.
    pub fn ptypes(&self) -> impl Iterator<Item = String> + '_ {
        (0..self.policies.len())
            .map(|i| key("p", i))
            .chain(self.role_types().map(|(g, _)| g))
    }

    /// Field names of rule type `ptype`, also its columns, e.g. `["sub", "obj", "act"]` for
    /// `p = sub, obj, act` and `["member", "role", "dom"]` for `g = _, _, _`.
    pub fn field_names(&self, ptype: &str) -> Option<Vec<String>> {
        if let Some(fields) = self.policy(ptype) {
            return Some(fields.clone());
        }
        Some(
            self.role(ptype)?
                .fields()
                .iter()
                .map(ToString::to_string)
                .collect(),
        )
    }

    /// The wildcard domain, if role definition `g` is domain-scoped and one is configured.
    pub fn wildcard(&self, g: &str) -> Option<&str> {
        self.role_domain_wildcard
            .as_deref()
            .filter(|_| self.role(g).is_some_and(RoleDefinition::has_domain))
    }
}

/// Prints the model as Casbin model config text.
impl fmt::Display for Model {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let joined = |fields: &[String]| fields.join(", ");
        writeln!(f, "[request_definition]")?;
        for (i, r) in self.requests.iter().enumerate() {
            writeln!(f, "{} = {}", key("r", i), joined(r))?;
        }
        writeln!(f, "\n[policy_definition]")?;
        for (i, p) in self.policies.iter().enumerate() {
            writeln!(f, "{} = {}", key("p", i), joined(p))?;
        }
        if !self.roles.is_empty() {
            writeln!(f, "\n[role_definition]")?;
            for (g, r) in self.role_types() {
                writeln!(f, "{g} = {r}")?;
            }
        }
        writeln!(f, "\n[policy_effect]")?;
        for (i, e) in self.effects.iter().enumerate() {
            writeln!(f, "{} = {e}", key("e", i))?;
        }
        writeln!(f, "\n[matchers]")?;
        for (i, m) in self.matchers.iter().enumerate() {
            writeln!(f, "{} = {}", key("m", i), m.expr.unescaped())?;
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
fn stored_model_query(locking: &str) -> String {
    let option = |key: &str| {
        format!("(coalesce(to_jsonb(m)->'options', to_jsonb(m)->'compiled')->>'{key}')")
    };
    format!(
        "SELECT m.conf, {level}::int, {wildcard} FROM {EXTSCHEMA}.model m WHERE m.name = $1 {locking}",
        level = option("max_hierarchy_level"),
        wildcard = option("role_domain_wildcard"),
    )
}

/// Model names: at most 32 lowercase letters, digits and single underscores, starting with a
/// letter, so they can be part of table names.
fn check_name(name: &str) -> Result<(), crate::Error> {
    let b = name.as_bytes();
    let valid = name.len() <= 32
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && !name.ends_with('_')
        && !name.contains("__")
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_');
    valid.ok_or_else(|| crate::Error::InvalidModelName(name.to_owned()))
}

thread_local! {
    /// pgcasbin.model's oid and owner; InvalidOid until read, and again once pgcasbin.model changes,
    /// when `MODELS` is dropped at the next access as well.
    static CATALOG: Cell<(pg_sys::Oid, pg_sys::Oid)> =
        const { Cell::new((pg_sys::InvalidOid, pg_sys::InvalidOid)) };
    static MODELS: RefCell<ModelCache> = RefCell::default();
}

/// Compiled models by name, dropping the least recently used beyond a capacity.
#[derive(Default)]
struct ModelCache {
    /// Each model with the `clock` of its last use.
    models: HashMap<String, (Rc<Model>, u64)>,
    clock: u64,
}

impl ModelCache {
    fn get(&mut self, name: &str) -> Option<Rc<Model>> {
        self.clock += 1;
        let (m, used) = self.models.get_mut(name)?;
        *used = self.clock;
        Some(m.clone())
    }

    fn insert(&mut self, name: &str, m: Rc<Model>, capacity: usize) {
        while self.models.len() >= capacity
            && let Some(lru) = self
                .models
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(name, _)| name.clone())
        {
            self.models.remove(&lru);
        }
        self.clock += 1;
        self.models.insert(name.to_owned(), (m, self.clock));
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

/// Clears this backend's cached models when pgcasbin.model changes; see `invalidate_model_relcache`.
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
        MODELS.with(|m| m.borrow_mut().clear());
        let (relid, owner) = Spi::connect(|c| {
            c.select(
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
    let c =
        Model::new(model, conf, max_hierarchy_level, role_domain_wildcard).map_err(|source| {
            crate::Error::Config {
                name: model.to_owned(),
                source,
            }
        })?;
    for (ptype, columns) in &c.extra_columns {
        crate::pg::is_column_list(columns).ok_or_else(|| crate::Error::InvalidExtraColumns {
            ptype: ptype.clone(),
            columns: columns.clone(),
        })?;
    }
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), crate::Error> {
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
        for sql in c
            .create_stmt_iter()
            .chain(c.create_suggested_index_stmt_iter())
        {
            client.update(sql.as_str(), None, &[])?;
        }
        create_rule_view(client)?;
        depend_on_extension(client, model)
    })?;
    invalidate_model_relcache();
    Ok(())
}

/// Makes DROP EXTENSION drop model `name`'s tables and views and pgcasbin.rule. They are not
/// members of the extension, so pg_dump dumps them, without this dependency, which refresh_model
/// adds back.
fn depend_on_extension(client: &mut SpiClient, name: &str) -> Result<(), crate::Error> {
    let relations = client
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
        .map(|row| row.get::<pg_sys::Oid>(1).map(Option::unwrap_or_default))
        .collect::<Result<Vec<_>, _>>()?;
    unsafe {
        let extension = pg_sys::ObjectAddress {
            classId: pg_sys::ExtensionRelationId,
            objectId: pg_sys::get_extension_oid(c"pg_casbin".as_ptr(), false),
            objectSubId: 0,
        };
        for relid in relations {
            let relation = pg_sys::ObjectAddress {
                classId: pg_sys::RelationRelationId,
                objectId: relid,
                objectSubId: 0,
            };
            pg_sys::recordDependencyOn(
                &relation,
                &extension,
                pg_sys::DependencyType::DEPENDENCY_AUTO,
            );
        }
    }
    Ok(())
}

/// Creates or replaces view pgcasbin.rule over the views of the models in pgcasbin.model.
fn create_rule_view(client: &mut SpiClient) -> Result<(), crate::Error> {
    let models = client
        .select(
            &format!("SELECT name FROM {EXTSCHEMA}.model ORDER BY name"),
            None,
            &[],
        )?
        .map(|row| row.get::<String>(1).map(Option::unwrap_or_default))
        .collect::<Result<Vec<_>, _>>()?;
    client.update(&Model::create_rule_view_stmt(&models), None, &[])?;
    Ok(())
}

/// Drops a model and all of its rules.
#[pg_extern(volatile, security_definer)]
fn drop_model(model: &str) -> Result<(), crate::Error> {
    check_name(model)?;
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), crate::Error> {
        let deleted = client
            .update(
                &format!("delete from {EXTSCHEMA}.model where name = $1 returning 1"),
                None,
                &[model.into()],
            )?
            .len();
        (deleted > 0).ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
        create_rule_view(client)?;
        client.update(
            &format!("DROP VIEW IF EXISTS {EXTSCHEMA}.rule_{model}"),
            None,
            &[],
        )?;
        let tables = client
            .select(
                &Model::tables_query(model, "oid::pg_catalog.regclass::text"),
                None,
                &[],
            )?
            .map(|row| row.get::<String>(1).map(Option::unwrap_or_default))
            .collect::<Result<Vec<_>, _>>()?;
        if !tables.is_empty() {
            client.update(&format!("DROP TABLE {}", tables.join(", ")), None, &[])?;
        }
        Ok(())
    })?;
    invalidate_model_relcache();
    Ok(())
}

/// Compiles a model from its stored conf and options with the installed pg_casbin, adds missing
/// materialized tables, re-creates the indexes and statistics derived from it and rebuilds its role
/// closures. Rules are kept.
#[pg_extern(volatile, security_definer)]
fn refresh_model(model: &str) -> Result<(), crate::Error> {
    check_name(model)?;
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), crate::Error> {
        #[allow(deprecated)]
        let stored = client.update(&stored_model_query("FOR UPDATE"), Some(1), &[model.into()])?;
        if stored.is_empty() {
            return Err(crate::Error::ModelNotFound(model.to_owned()));
        }
        let (conf, level, wildcard) = stored.first().get_three::<String, i32, String>()?;
        let c = Model::new(
            model,
            &conf.unwrap_or_default(),
            level.unwrap_or(10),
            wildcard.as_deref(),
        )
        .map_err(|source| crate::Error::Config {
            name: model.to_owned(),
            source,
        })?;
        MODELS.with(|ms| ms.borrow_mut().remove(model));
        let drops = client
            .select(c.drop_suggested_index_stmts_query().as_str(), None, &[])?
            .map(|row| row.get::<String>(1).map(Option::unwrap_or_default))
            .collect::<Result<Vec<_>, _>>()?;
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
                    for (table, sql) in c.create_materialized_table_stmt_iter() {
                        let missing = client
                            .select(
                                "SELECT pg_catalog.to_regclass($1) IS NULL",
                                Some(1),
                                &[table.as_str().into()],
                            )?
                            .first()
                            .get_one::<bool>()?
                            .unwrap_or_default();
                        if missing {
                            client.update(sql.as_str(), None, &[])?;
                        }
                    }
                    for sql in drops
                        .into_iter()
                        .chain(c.create_suggested_index_stmt_iter())
                    {
                        client.update(sql.as_str(), None, &[])?;
                    }
                    client.update(&c.create_view_stmt(), None, &[])?;
                    create_rule_view(client)?;
                    depend_on_extension(client, model)
                },
            )
        }?;
        crate::ivm::refresh(client, model, None)
    })?;
    invalidate_model_relcache();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matcher::Unescape;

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
        Model::new("test", conf, level, wildcard).map_err(|e| e.to_string())
    }

    #[test]
    fn compiles_rbac_with_domains() {
        let c = compile(RBAC_DOM, 10, None).unwrap();
        assert_eq!(c.requests, [["sub", "dom", "obj", "act"]]);
        assert_eq!(c.role("g"), Some(RoleDefinition::GroupingWithDomain));
        assert_eq!(c.effects, [Effect::AllowAndNotDeny]);
        assert_eq!(c.field_names("g2").unwrap(), ["member", "role"]);
        assert_eq!(c.field_names("p2"), None);
        assert_eq!(c.role("g3"), None);
        assert_eq!(c.ptypes().collect::<Vec<_>>(), ["p", "g", "g2"]);
        assert!(c.check(Context::default(), 0).contains("not exists"));
    }

    #[test]
    fn lists_candidates_of_fields_read_by_rule_comparisons() {
        let c = compile(RBAC_DOM, 10, None).unwrap();
        let candidates = |field| c.candidates(Context::default(), field);
        // r.obj through g2's closure and r.sub through g's in domain $2; only allow rules can
        // allow. r.dom is also g's domain, which lists nothing.
        let obj = candidates(2).unwrap();
        assert!(obj.starts_with("select c.member from"), "{obj}");
        assert!(
            obj.contains("c.role = p.v2") && obj.contains("p.v4 = 'allow'"),
            "{obj}"
        );
        assert!(candidates(1).is_none());
        assert!(candidates(0).unwrap().contains("c.dom = $2"));
        // In g(r.sub, p.sub, r.sub) the domain would compare with the listed field, NULL there.
        let own_domain = compile(
            &RBAC_DOM.replace("g(r.sub, p.sub, r.dom)", "g(r.sub, p.sub, r.sub)"),
            10,
            None,
        )
        .unwrap();
        assert!(own_domain.candidates(Context::default(), 0).is_none());
        // keyMatch is no comparison the rules can list values from.
        let keys = compile(
            &RBAC_DOM.replace("g2(r.obj, p.obj)", "keyMatch(r.obj, p.obj)"),
            10,
            None,
        )
        .unwrap();
        assert!(keys.candidates(Context::default(), 2).is_none());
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
    fn compiles_tenant_model() {
        let c = compile(TENANT, 10, Some("*")).unwrap();
        assert_eq!(c.effects, [Effect::Priority]);
        let check_sql = c.check(Context::default(), 0);
        assert_eq!(c.ptypes().collect::<Vec<_>>(), ["p", "g"]);
        assert_eq!(c.field_names("p").unwrap().len(), 6);
        assert!(check_sql.contains("c.dom in ($2, '*')"));
        assert!(
            check_sql.contains("(p.v1 = any(array[$2, '*']::text[]))"),
            "{check_sql}"
        );
        assert!(check_sql.contains("pgcasbin.rule_test__p"), "{check_sql}");
        let ddl: Vec<String> = c.create_suggested_index_stmt_iter().collect();
        for stmt in [
            r#"CREATE INDEX rule_test__p_casbin1 ON pgcasbin.rule_test__p ("tenant", "act", "sub")"#,
            r#"CREATE INDEX rule_test__p_casbin2 ON pgcasbin.rule_test__p ("act", "tenant", "sub")"#,
            r#"CREATE INDEX rule_test__p_casbin3 ON pgcasbin.rule_test__p ("sub", "tenant", "act")"#,
            r#"CREATE STATISTICS pgcasbin.rule_test__p_casbin4 ON "tenant", "act", "sub" FROM pgcasbin.rule_test__p"#,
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
            "|| r_sub == \"root\" && p2_eft".unescaped(),
            "|| r.sub == \"root\" && p2.eft"
        );
        assert_eq!(
            "priority(p_eft) || deny_x".unescaped(),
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
            .flat_map(|(sec, map)| {
                map.iter().map(move |(key, a)| {
                    (sec.clone(), key.clone(), a.value.clone(), a.tokens.clone())
                })
            })
            .collect();
        out.sort();
        out
    }

    fn row(
        sec: &str,
        key: &str,
        value: &str,
        tokens: &[&str],
    ) -> (String, String, String, Vec<String>) {
        (
            sec.into(),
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
        assert_eq!(m.policies, [["sub", "obj", "act"]]);
        assert_eq!(
            m.roles,
            [RoleDefinition::Grouping, RoleDefinition::GroupingWithDomain]
        );
        assert_eq!(m.effects, [Effect::Allow]);
        assert_eq!(
            m.matchers[0].expr,
            "g(r_sub, p_sub) && r_obj == p_obj && r_act == p_act"
        );
        assert_eq!((m.matchers[0].r, m.matchers[0].p), (Some(0), Some(0)));
        assert_eq!(m.field_names("p").unwrap(), ["sub", "obj", "act"]);
        assert_eq!(m.field_names("g").unwrap(), ["member", "role"]);
        assert_eq!(m.field_names("g2").unwrap(), ["member", "role", "dom"]);
        assert_eq!(m.ptypes().collect::<Vec<_>>(), ["p", "g", "g2"]);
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
            let checks = |m: &Model| {
                m.matchers
                    .iter()
                    .map(|m| m.checks.borrow().clone())
                    .collect::<Vec<_>>()
            };
            assert_eq!(reparsed.to_string(), m.to_string(), "{conf}");
            assert_eq!(checks(&reparsed), checks(&m), "{conf}");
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
            (0..n)
                .map(|i| format!("{} = sub, obj, act", key("p", i)))
                .join("\n")
        };
        assert!(compile(&RBAC.replace("p = sub, obj, act", &policies(256)), 10, None).is_ok());
        assert_eq!(
            err(RBAC.replace("p = sub, obj, act", &policies(257))),
            "section p has more than 256 definitions"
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
        let mut columns: Vec<_> = m.extra_columns.iter().collect();
        columns.sort();
        assert_eq!(
            columns,
            [
                (
                    &"g2".to_owned(),
                    &"created_at timestamptz default now()".to_owned()
                ),
                (&"p".to_owned(), &"product text not null".to_owned())
            ]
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
m4 = r.sub == p.sub && r.obj == p2.obj
m5 = r.sub == \"p3_admin\"
";

    #[test]
    fn compiles_each_matcher_per_effect_and_rules() {
        let m = compile(MULTIPLE, 10, None).unwrap();
        assert_eq!(m.ptypes().collect::<Vec<_>>(), ["p", "p2", "p3", "g"]);
        assert_eq!(m.field_names("p2").unwrap(), ["sub", "obj", "eft"]);
        assert_eq!(m.field_names("p3").unwrap(), ["a", "b"]);
        assert_eq!(m.field_names("p1"), None);
        assert_eq!(m.field_names("p4"), None);
        let compiled = || {
            m.matchers
                .iter()
                .map(|m| {
                    let mut checks: Vec<_> = m.checks.borrow().keys().copied().collect();
                    checks.sort_by_key(|(e, rules, varying)| (format!("{e:?}"), *rules, *varying));
                    (m.r, m.p, m.bindable, checks)
                })
                .collect::<Vec<_>>()
        };
        use Effect::{Allow, DenyOverride};
        // Creating the model compiles two checks per matcher, which validates it: with every
        // request field fixed, and with every one varying per row.
        let all = u8::MAX;
        assert_eq!(
            compiled(),
            [
                (
                    Some(0),
                    Some(0),
                    true,
                    vec![(Allow, Some(0), 0), (Allow, Some(0), all)]
                ),
                (
                    Some(1),
                    Some(1),
                    true,
                    vec![(Allow, Some(1), 0), (Allow, Some(1), all)]
                ),
                // m3 reads no p field: evaluated once against an empty rule, whatever the p.
                (
                    Some(0),
                    None,
                    true,
                    vec![(Allow, None, 0), (Allow, None, all)]
                ),
                // m4 reads both p and p2, so no context can evaluate it.
                (None, None, false, vec![]),
                (
                    Some(0),
                    None,
                    true,
                    vec![(Allow, None, 0), (Allow, None, all)]
                ),
            ]
        );
        let check = |ctx: &str| {
            let ctx = m
                .context("", ["r", "p", "e", "m"].map(|s| ctx_part(ctx, s)))
                .unwrap();
            m.check(ctx, 0).to_string()
        };
        assert_eq!(check("r p2 e m3"), check("r p3 e m3"));
        assert!(!check("r p e m3").contains("rule_test"));
        assert!(check("r p3 e m5").contains("pgcasbin.rule_test__p3 "));
        assert!(!check("r p2 e m5").contains("rule_test"));
        assert_eq!(check("r p2 e2 m3"), "select true");
        assert!(check("r2 p2 e m2").contains("pgcasbin.rule_test__p2 "));
        assert!(check("r2 p2 e m2").contains("($1 = p.v0)"));
        // The eft field of the context's policy definition decides.
        assert!(check("r2 p2 e2 m2").contains("p.v2 = 'deny'"));
        // Others are compiled on first use; contexts differing in an unread p share one.
        let m5 = &compiled()[4].3;
        assert_eq!(
            m5,
            &[(Allow, None, 0), (Allow, None, all), (Allow, Some(2), 0)]
        );
        assert_eq!(
            compiled()[2].3,
            [
                (Allow, None, 0),
                (Allow, None, all),
                (DenyOverride, None, 0)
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
    }

    /// The definition of section `sec` in a context written as `r2 p2 e m2`.
    fn ctx_part<'a>(ctx: &'a str, sec: &str) -> &'a str {
        ctx.split(' ').find(|d| d.starts_with(sec)).unwrap()
    }

    #[test]
    fn enforce_context_names_definitions_like_casbin() {
        let m = compile(MULTIPLE, 10, None).unwrap();
        let ctx = |context: &str, names: [&str; 4]| {
            m.context(context, names)
                .map(|c| c.to_string())
                .map_err(|e| e.to_string())
        };
        assert_eq!(ctx("", ["", "", "", ""]).unwrap(), "r, p, e, m");
        assert_eq!(ctx("2", ["", "", "", ""]).unwrap(), "r2, p2, e2, m2");
        assert_eq!(ctx("2", ["", "", "e", ""]).unwrap(), "r2, p2, e, m2");
        assert_eq!(ctx("", ["", "p3", "", "m3"]).unwrap(), "r, p3, e, m3");
        for (context, names, missing) in [
            ("3", ["", "", "", ""], "r3"),
            ("1", ["", "", "", ""], "r1"),
            ("", ["", "", "e3", ""], "e3"),
            ("", ["", "", "", "p"], "p"),
            ("", ["", "p02", "", ""], "p02"),
        ] {
            assert_eq!(
                ctx(context, names).unwrap_err(),
                format!("model \"test\" has no definition \"{missing}\"")
            );
        }
        assert_eq!(
            ctx("", ["", "p2", "", ""]).unwrap_err(),
            "matcher of model \"test\" reads p.sub, which enforce context (r, p2, e, m) does not bind"
        );
        assert_eq!(
            ctx("", ["", "", "", "m4"]).unwrap_err(),
            "matcher of model \"test\" reads p2.obj, which enforce context (r, p, e, m4) does not bind"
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
