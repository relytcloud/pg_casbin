//! Casbin models as pg_casbin supports them: read from casbin-rs's `DefaultModel`, compiled to SQL
//! over per-model rule and role-closure partitions (see `ddl`, `decision`, `matcher`), and managed
//! by pgcasbin.create_model/drop_model, which run as the extension owner (execute revoked
//! from public).

use crate::EXTSCHEMA;
use crate::matcher::{self, Unescape};
use crate::pg::OrPgError;
use casbin::Model as _;
use pgrx::datum::DatumWithOid;
use pgrx::prelude::*;
use pgrx::spi::{OwnedPreparedStatement, SpiClient};
use pgrx::{JsonB, PgBuiltInOids, PgOid};
use serde::{Deserialize, Serialize};
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashMap;
use std::fmt;
use std::rc::Rc;

pub const COMPILER_VERSION: i32 = 12;

/// Fields stored per rule, in columns v0..v5 of pgcasbin.rule, as in Casbin's SQL adapters.
pub const RULE_COLUMNS: usize = 6;

/// The rule columns joined by `sep`, column i written by `f`: `rule_columns(", ", |i| format!("v{i}"))`
/// is `v0, v1, v2, v3, v4, v5`.
pub fn rule_columns(sep: &str, f: impl Fn(usize) -> String) -> String {
    (0..RULE_COLUMNS).map(f).collect::<Vec<_>>().join(sep)
}

/// Why a model config, with its options, cannot be compiled.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("{0}")]
    Casbin(#[from] casbin::Error),
    #[error("missing definition \"{0}\"")]
    MissingDefinition(String),
    #[error("only a single \"{0}\" definition is supported")]
    MultipleDefinitions(String),
    #[error("policy definition p has {0} fields, at most {max} are supported", max = RULE_COLUMNS)]
    TooManyPolicyFields(usize),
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
#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct Model {
    // Config sections, in order r, p, g, e, m.
    /// `r`, request field names.
    ///
    /// `r = sub, obj, act` get `.request = ["sub", "obj", "act"]`
    pub request: Vec<String>,
    /// `p`. Like Casbin's default enforce context, a model has a single r, p, e and m; more
    /// policy types (p2, ...) would need enforce contexts and are rejected.
    ///
    /// `p = sub, obj, act` get `.policy = ["sub", "obj", "act"]`
    pub policy: Vec<String>,
    /// `g`, `g2`, ...: Casbin numbers definitions consecutively.
    ///
    /// `g = _, _` and `g2 = _, _, _` get `.roles = [Grouping, GroupingWithDomain]`
    pub roles: Vec<RoleDefinition>,
    /// `e = some(where (p.eft == allow))` get `.effect = Allow`
    pub effect: Effect,
    /// Matcher as escaped by casbin-rs; see `matcher::parse`.
    ///
    /// `m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act` get
    /// `.matcher = "g(r_sub, p_sub) && r_obj == p_obj && r_act == p_act"`
    pub matcher: String,

    // Derived from the above and the options.
    /// Boolean expression deciding a request whose fields are $1..$n (never NULL). With `P` for
    /// the p rules (or one empty rule if there are none):
    pub expr: String,

    // Options passed to pgcasbin.create_model.
    /// The model's name, part of its table names: `pgcasbin.rule_{name}__p`.
    pub name: String,
    /// Role links followed at most.
    pub max_hierarchy_level: i32,
    /// Role links in this domain apply in every domain.
    pub role_domain_wildcard: Option<String>,

    // Per-backend state, not stored in pgcasbin.model.
    /// `check_sql()`, prepared on first `enforce()`.
    #[serde(skip)]
    prepared_check: PreparedStatement,
}

/// A role definition: `g = _, _` links a member to a role; `g = _, _, _` scopes the link to a
/// domain. Stored like a rule with fields member, role[, dom].
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RoleDefinition {
    Grouping,
    GroupingWithDomain,
}

/// The policy effects Casbin defines (casbin-go has all five, casbin-rs the first four), parsed
/// from and printed as written in a model config.
#[derive(
    Serialize, Deserialize, Clone, Copy, Debug, PartialEq, strum::EnumString, strum::Display,
)]
#[serde(rename_all = "snake_case")]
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
    pub fn has_domain(self) -> bool {
        self == RoleDefinition::GroupingWithDomain
    }

    pub fn fields(self) -> &'static [&'static str] {
        match self {
            RoleDefinition::Grouping => &["member", "role"],
            RoleDefinition::GroupingWithDomain => &["member", "role", "dom"],
        }
    }
}

/// Parses a role definition's value, e.g. `_, _`; the caller names the definition in errors.
impl std::str::FromStr for RoleDefinition {
    type Err = ();

    fn from_str(value: &str) -> Result<RoleDefinition, ()> {
        match value.split(',').map(str::trim).collect::<Vec<_>>()[..] {
            ["_", "_"] => Ok(RoleDefinition::Grouping),
            ["_", "_", "_"] => Ok(RoleDefinition::GroupingWithDomain),
            _ => Err(()),
        }
    }
}

/// Prints the role definition's value, e.g. `_, _`.
impl fmt::Display for RoleDefinition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(vec!["_"; self.fields().len()].join(", ").as_str())
    }
}

/// `g`, `g2`, `g3`, ... for index 0, 1, 2, ...
fn key(prefix: &str, i: usize) -> String {
    if i == 0 {
        prefix.to_owned()
    } else {
        format!("{prefix}{}", i + 1)
    }
}

impl Model {
    /// Parses a Casbin model config and compiles it.
    pub fn new(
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
        // The value of definition `key`, the only one in its section: `sub, obj, act` for `r`.
        let definition = |key: &str| -> Result<&str, Error> {
            let section = sections
                .get(key)
                .filter(|s| s.contains_key(key))
                .ok_or_else(|| Error::MissingDefinition(key.to_owned()))?;
            if section.len() != 1 {
                return Err(Error::MultipleDefinitions(key.to_owned()));
            }
            Ok(&section[key].value)
        };
        let field_names = |value: &str| -> Vec<String> {
            value.split(',').map(|f| f.trim().to_owned()).collect()
        };

        let request = field_names(definition("r")?);
        let policy = field_names(definition("p")?);
        if policy.len() > RULE_COLUMNS {
            return Err(Error::TooManyPolicyFields(policy.len()));
        }

        // casbin-rs loads g, g2, g3, ... until the first missing number.
        let roles = sections
            .get("g")
            .into_iter()
            .flat_map(|d| {
                (0..d.len()).map(move |i| {
                    let g = key("g", i);
                    let value = d[&g].value.as_str();
                    value
                        .parse::<RoleDefinition>()
                        .map_err(|()| Error::UnsupportedRoleDefinition {
                            name: g,
                            value: value.to_owned(),
                        })
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let e = definition("e")?.trim().unescaped();
        let effect: Effect = e.parse().map_err(|_| Error::UnsupportedEffect(e.clone()))?;
        if effect == Effect::SubjectPriority && roles.is_empty() {
            return Err(Error::SubjectPriorityWithoutRoles);
        }

        let matcher = definition("m")?.to_owned();
        if role_domain_wildcard.is_some() && !roles.iter().any(|r| r.has_domain()) {
            return Err(Error::WildcardWithoutDomain);
        }
        let mut m = Model {
            request,
            policy,
            roles,
            effect,
            matcher,
            expr: String::new(),
            name: name.to_owned(),
            max_hierarchy_level,
            role_domain_wildcard: role_domain_wildcard.map(str::to_owned),
            prepared_check: PreparedStatement::default(),
        };
        m.expr = m.enforce_expr()?;
        Ok(m)
    }

    /// `select <expr>`, run by `enforce()` and inlined by the planner hook.
    pub fn check_sql(&self) -> String {
        format!("select {}", self.expr)
    }

    /// Decides a request (fields $1..$n, none NULL) with the prepared `check_sql()`.
    pub fn enforce(&self, request: &[&str]) -> bool {
        Spi::connect(|client| {
            let statement = self.prepared_check.0.get_or_init(|| {
                let types = vec![PgOid::BuiltIn(PgBuiltInOids::TEXTOID); self.request.len()];
                client
                    .prepare(self.check_sql().as_str(), &types)
                    .or_pg_error()
                    .keep()
            });
            let args: Vec<DatumWithOid> = request.iter().map(|v| (*v).into()).collect();
            client
                .select(statement, Some(1), &args)?
                .first()
                .get_one::<bool>()
        })
        .or_pg_error()
        .unwrap_or(false)
    }

    /// The model `name` from this backend's cache, read from pgcasbin.model on first use; None if
    /// there is no such model.
    pub fn cached(name: &str) -> Option<Rc<Model>> {
        // clear models cache if stale
        // Drops the cached models if pgcasbin.model changed.
        let _ = model_relid_and_owner();
        if let Some(m) = MODELS.with(|m| m.borrow().get(name).cloned()) {
            return Some(m);
        }
        let m: Model = Spi::connect(|client| {
            let t = client
                .select(
                    &format!(
                        "select compiled, compiler_version from {EXTSCHEMA}.model where name = $1"
                    ),
                    Some(1),
                    &[name.into()],
                )
                .or_pg_error();
            if t.is_empty() {
                return None;
            }
            let (json, version) = t.first().get_two::<JsonB, i32>().or_pg_error();
            (version == Some(COMPILER_VERSION))
                .ok_or_else(|| crate::Error::OutdatedModel(name.to_owned()))
                .or_pg_error();
            Some(serde_json::from_value(json.expect("compiled is not null").0).or_pg_error())
        })?;
        let m = Rc::new(m);
        MODELS.with(|ms| ms.borrow_mut().insert(name.to_owned(), m.clone()));
        Some(m)
    }

    pub fn role(&self, gtype: &str) -> Option<RoleDefinition> {
        // `g` -> 0, `g2` -> 1, ...
        let i = match gtype.strip_prefix('g')? {
            "" => 0,
            n => n.parse::<usize>().ok().filter(|&n| n >= 2)? - 1,
        };
        self.roles.get(i).copied()
    }

    /// Role definitions with their names (`g`, `g2`, ...).
    pub fn role_types(&self) -> impl Iterator<Item = (String, RoleDefinition)> + '_ {
        self.roles
            .iter()
            .enumerate()
            .map(|(i, r)| (key("g", i), *r))
    }

    /// Rule types: `p` followed by the role definitions.
    pub fn ptypes(&self) -> impl Iterator<Item = String> {
        std::iter::once("p".to_owned()).chain(self.role_types().map(|(g, _)| g))
    }

    /// Field names of rule type `ptype` in column order (v0, v1, ...), e.g. `["sub", "obj", "act"]`
    /// for `p = sub, obj, act` and `["member", "role", "dom"]` for `g = _, _, _`.
    pub fn field_names(&self, ptype: &str) -> Option<Vec<String>> {
        match ptype {
            "p" => Some(self.policy.clone()),
            g => Some(
                self.role(g)?
                    .fields()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
        }
    }

    pub fn arity(&self, ptype: &str) -> Option<usize> {
        match ptype {
            "p" => Some(self.policy.len()),
            g => Some(self.role(g)?.fields().len()),
        }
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
        writeln!(f, "[request_definition]\nr = {}\n", self.request.join(", "))?;
        writeln!(f, "[policy_definition]\np = {}", self.policy.join(", "))?;
        if !self.roles.is_empty() {
            writeln!(f, "\n[role_definition]")?;
            for (g, r) in self.role_types() {
                writeln!(f, "{g} = {r}")?;
            }
        }
        writeln!(f, "\n[policy_effect]\ne = {}\n", self.effect)?;
        writeln!(f, "[matchers]\nm = {}", self.matcher.unescaped())
    }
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

/// A statement prepared on first use in this backend; not part of a model's value.
#[derive(Default)]
struct PreparedStatement(OnceCell<OwnedPreparedStatement>);

impl fmt::Debug for PreparedStatement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreparedStatement")
    }
}

impl PartialEq for PreparedStatement {
    fn eq(&self, _: &PreparedStatement) -> bool {
        true
    }
}

thread_local! {
    /// pgcasbin.model's oid and owner; InvalidOid until read, and again once pgcasbin.model changes,
    /// when `MODELS` is dropped at the next access as well.
    static CATALOG: Cell<(pg_sys::Oid, pg_sys::Oid)> =
        const { Cell::new((pg_sys::InvalidOid, pg_sys::InvalidOid)) };
    static MODELS: RefCell<HashMap<String, Rc<Model>>> = RefCell::new(HashMap::new());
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
        .or_pg_error();
        let catalog = (
            relid.expect("the model table exists"),
            owner.expect("the model table has an owner"),
        );
        CATALOG.set(catalog);
        catalog
    }
}

/// Runs each statement.
fn run(client: &mut SpiClient, sqls: impl IntoIterator<Item = String>) {
    for sql in sqls {
        client.update(sql.as_str(), None, &[]).or_pg_error();
    }
}

/// Parses and compiles a Casbin model; creates its rule/closure partitions, indexes,
/// statistics and triggers. Matchers are parsed by casbin-rs and translated to SQL: `&&`,
/// `||`, `!`, comparisons and `in` on r/p fields and literals, role calls (g, g2, ...),
/// keyMatch, and keyMatch2..5, regexMatch, globMatch, ipMatch (evaluated by casbin-rs through
/// SQL functions such as pgcasbin.key_match2). All five Casbin effects are supported, ordered as in
/// casbin-go. Only policy type p is enforced; p2, p3, ... are stored. eval(), attribute access, role-name matching functions and conditional
/// role links are rejected.
/// max_hierarchy_level: role links followed at most, as in casbin-go.
/// role_domain_wildcard: role links in this domain apply in every domain, like Casbin with a
/// keyMatch domain matching function and '*' links.
#[pg_extern(volatile, security_definer)]
fn create_model(
    conf: &str,
    model: default!(&str, "'default'"),
    max_hierarchy_level: default!(i32, 10),
    role_domain_wildcard: default!(Option<&str>, "NULL"),
) {
    check_name(model).or_pg_error();
    let c = Model::new(model, conf, max_hierarchy_level, role_domain_wildcard)
        .map_err(|source| crate::Error::Config {
            name: model.to_owned(),
            source,
        })
        .or_pg_error();
    crate::pg::Spi::privileged_connect_mut(|client| {
        let compiled = JsonB(serde_json::to_value(&c).or_pg_error());
        let inserted = client
            .update(
                &format!(
                    "INSERT INTO {EXTSCHEMA}.model (name, conf, compiled, compiler_version) VALUES ($1, $2, $3, $4)
                    ON CONFLICT (name) DO NOTHING
                    RETURNING 1"
                ),
                None,
                &[model.into(), conf.into(), compiled.into(), COMPILER_VERSION.into()],
            )
            .or_pg_error()
            .len();
        (inserted > 0)
            .ok_or_else(|| crate::Error::ModelExists(model.to_owned()))
            .or_pg_error();
        run(client, c.create_sql_iter());
        run(client, c.create_index_sql_iter());
    });
    invalidate_model_relcache();
}

/// Drops a model and all of its rules.
#[pg_extern(volatile, security_definer)]
fn drop_model(model: &str) {
    check_name(model).or_pg_error();
    crate::pg::Spi::privileged_connect_mut(|client| {
        let deleted = client
            .update(
                &format!("delete from {EXTSCHEMA}.model where name = $1 returning 1"),
                None,
                &[model.into()],
            )
            .or_pg_error()
            .len();
        (deleted > 0)
            .ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))
            .or_pg_error();
        run(client, Model::drop_sql_iter(model));
    });
    invalidate_model_relcache();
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
        assert_eq!(c.request, ["sub", "dom", "obj", "act"]);
        assert_eq!(c.role("g"), Some(RoleDefinition::GroupingWithDomain));
        assert_eq!(c.effect, Effect::AllowAndNotDeny);
        assert_eq!(c.field_names("g2").unwrap(), ["member", "role"]);
        assert_eq!(c.field_names("p2"), None);
        assert_eq!(c.role("g3"), None);
        assert_eq!(c.ptypes().collect::<Vec<_>>(), ["p", "g", "g2"]);
        assert!(c.expr.contains("not exists"));
    }

    #[test]
    fn compiles_tenant_model() {
        let c = compile(TENANT, 10, Some("*")).unwrap();
        assert_eq!(c.effect, Effect::Priority);
        assert_eq!(c.ptypes().collect::<Vec<_>>(), ["p", "g"]);
        assert_eq!(c.arity("p"), Some(6));
        assert!(c.expr.contains("c.dom in ($2, '*')"));
        assert!(
            c.expr.contains("(p.v1 = any(array[$2, '*']::text[]))"),
            "{}",
            c.expr
        );
        assert!(c.expr.contains("pgcasbin.rule_test__p"), "{}", c.expr);
        let ddl: Vec<String> = c.create_index_sql_iter().collect();
        for stmt in [
            "CREATE INDEX ON pgcasbin.rule_test__p (v1, v3, v0)",
            "CREATE INDEX ON pgcasbin.rule_test__p (v3, v1, v0)",
            "CREATE INDEX ON pgcasbin.rule_test__p (v0, v1, v3)",
            "CREATE STATISTICS ON v1, v3, v0 FROM pgcasbin.rule_test__p",
            "CREATE INDEX ON pgcasbin.role_closure_test__g (member, dom, role)",
        ] {
            assert!(ddl.iter().any(|s| s == stmt), "missing {stmt}: {ddl:#?}");
        }
    }

    #[test]
    fn rejects_unsupported_models() {
        let conf = RBAC_DOM.replace("r.act == p.act", "myFunc(r.act, p.act)");
        assert!(compile(&conf, 10, None).unwrap_err().contains("myFunc"));
        let conf = RBAC_DOM.replace("r.act == p.act", "r.sub.Owner == p.sub");
        assert!(compile(&conf, 10, None).unwrap_err().contains("ABAC"));
        let conf = RBAC_DOM.replace("r.act == p.act", "eval(p.act)");
        assert!(compile(&conf, 10, None).unwrap_err().contains("eval"));
        let conf = RBAC_DOM.replace(
            "r.act == p.act",
            "r.act == p.act && r.sub != \"root\" && !(r.act in [\"purge\"])",
        );
        assert!(compile(&conf, 10, None).is_ok());
        let conf = RBAC_DOM.replace("g = _, _, _", "g = _, _");
        assert!(
            compile(&conf, 10, Some("*"))
                .unwrap_err()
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
        assert_eq!(m.request, ["sub", "obj", "act"]);
        assert_eq!(m.policy, ["sub", "obj", "act"]);
        assert_eq!(
            m.roles,
            [RoleDefinition::Grouping, RoleDefinition::GroupingWithDomain]
        );
        assert_eq!(m.effect, Effect::Allow);
        assert_eq!(
            m.matcher,
            "g(r_sub, p_sub) && r_obj == p_obj && r_act == p_act"
        );
        assert_eq!(m.field_names("p").unwrap(), ["sub", "obj", "act"]);
        assert_eq!(m.field_names("g").unwrap(), ["member", "role"]);
        assert_eq!(m.field_names("g2").unwrap(), ["member", "role", "dom"]);
        assert_eq!(m.ptypes().collect::<Vec<_>>(), ["p", "g", "g2"]);
    }

    #[test]
    fn model_from_tenant_model() {
        let m = compile(TENANT_COMMENTED, 10, None).unwrap();
        assert_eq!(m.request, ["sub", "tenant", "obj", "act"]);
        assert_eq!(m.policy.len(), 6);
        assert_eq!(m.roles, [RoleDefinition::GroupingWithDomain]);
        assert_eq!(m.effect, Effect::Priority);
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
            assert_eq!(compile(&m.to_string(), 10, None).unwrap(), m, "{conf}");
        }
    }

    #[test]
    fn rejects_unsupported_definitions() {
        let err = |conf: String| compile(&conf, 10, None).unwrap_err();
        assert!(err(RBAC.replace("g = _, _", "g = _, _, (_, _)")).contains("role definition g"));
        assert!(
            err(RBAC.replace("m = g(", "m2 = r.sub == p.sub\nm = g(")).contains("single \"m\"")
        );
        assert!(
            err(RBAC.replace("p = sub, obj, act", "p = sub, obj, act\np2 = sub, obj"))
                .contains("single \"p\"")
        );
        assert!(
            err(RBAC.replace("e = some(where (p.eft == allow))", "e = max(p.eft)"))
                .contains("policy effect")
        );
        assert!(
            err(RBAC.replace("p = sub, obj, act", "p = a, b, c, d, e, f, g"))
                .contains("at most 6 are supported")
        );
    }

    #[test]
    fn model_names() {
        assert!(check_name("docs_v2").is_ok());
        for bad in ["", "Docs", "a__b", "a_", "1a", "a-b"] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
    }
}
