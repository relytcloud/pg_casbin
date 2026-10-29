//! Casbin models as pg_casbin supports them: read from casbin-rs's `DefaultModel`, compiled to SQL
//! over per-model rule and role-closure partitions (see `ddl`, `decision`, `matcher`), and managed
//! by casbin.create_model/alter_model/drop_model, which run as the extension owner (execute revoked
//! from public). Generated SQL names the model as `MODEL_NAME`; `bind` fills it in.

use crate::catalog::{self, privileged, OrError};
use crate::matcher;
use casbin::Model as _;
use pgrx::prelude::*;
use pgrx::spi::SpiClient;
use pgrx::JsonB;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

pub const COMPILER_VERSION: i32 = 10;

/// Rule fields stored per rule (columns v0..v5), as in Casbin's SQL adapters.
const MAX_FIELDS: usize = 6;

/// A Casbin model config, stored in casbin.model with pg_casbin's options and the SQL compiled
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
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Model {
    /// `r`: request field names.
    pub request: Vec<String>,
    /// `p`. Like Casbin's default enforce context, a model has a single r, p, e and m; more
    /// policy types (p2, ...) would need enforce contexts and are rejected.
    pub policy: PolicyDefinition,
    /// `g`, `g2`, ...: Casbin numbers definitions consecutively.
    pub roles: Vec<RoleDefinition>,
    pub effect: Effect,
    /// Matcher as escaped by casbin-rs (`r.sub` -> `r_sub`); see `matcher::parse`.
    pub matcher: String,
    /// Field names per policy type and role definition; field i is stored in column v{i}.
    pub fields: BTreeMap<String, Vec<String>>,
    pub max_hierarchy_level: i32,
    /// Role links in this domain apply in every domain.
    pub role_domain_wildcard: Option<String>,
    /// Boolean expression deciding a request whose fields are $1..$n (never NULL).
    pub expr: String,
    /// `select <expr>`, run by casbin.enforce() and inlined by the planner hook.
    pub check: String,
}

/// A policy definition such as `p = sub, obj, act`: 1 to 6 named fields, stored in columns
/// v0..v5 of casbin.rule.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(try_from = "Vec<String>", into = "Vec<String>")]
pub struct PolicyDefinition(Vec<String>);

/// A role definition: `g = _, _` links a member to a role; `g = _, _, _` scopes the link to a
/// domain. Stored like a rule with fields member, role[, dom].
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RoleDefinition {
    Grouping,
    GroupingWithDomain,
}

/// The policy effects Casbin defines (casbin-go has all five, casbin-rs the first four).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Allow,
    AllowAndNotDeny,
    Priority,
    DenyOverride,
    SubjectPriority,
}

impl PolicyDefinition {
    pub fn fields(&self) -> &[String] {
        &self.0
    }

    pub fn position(&self, field: &str) -> Option<usize> {
        self.0.iter().position(|f| f == field)
    }
}

impl TryFrom<Vec<String>> for PolicyDefinition {
    type Error = String;

    fn try_from(fields: Vec<String>) -> Result<PolicyDefinition, String> {
        if fields.is_empty() || fields.len() > MAX_FIELDS {
            return Err(format!("has {} fields, at most {MAX_FIELDS} are supported", fields.len()));
        }
        Ok(PolicyDefinition(fields))
    }
}

impl From<PolicyDefinition> for Vec<String> {
    fn from(p: PolicyDefinition) -> Vec<String> {
        p.0
    }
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

impl Effect {
    /// The effect as written in a model config.
    pub fn expression(self) -> &'static str {
        match self {
            Effect::Allow => "some(where (p.eft == allow))",
            Effect::AllowAndNotDeny => "some(where (p.eft == allow)) && !some(where (p.eft == deny))",
            Effect::Priority => "priority(p.eft) || deny",
            Effect::DenyOverride => "!some(where (p.eft == deny))",
            Effect::SubjectPriority => "subjectPriority(p.eft) || deny",
        }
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

/// The index of `key` (`g` -> 0, `g2` -> 1) among definitions named with `prefix`.
fn index(prefix: &str, key: &str) -> Option<usize> {
    match key.strip_prefix(prefix)? {
        "" => Some(0),
        n => n.parse::<usize>().ok().filter(|&n| n >= 2).map(|n| n - 1),
    }
}

impl Model {
    /// Parses a Casbin model config and compiles it.
    pub fn new(conf: &str, max_hierarchy_level: i32, role_domain_wildcard: Option<&str>) -> Result<Model, String> {
        if max_hierarchy_level < 1 {
            return Err("max_hierarchy_level must be at least 1".into());
        }
        let m = pollster::block_on(casbin::DefaultModel::from_str(conf)).map_err(|e| e.to_string())?;
        let sections = m.get_model();
        let section = |sec: &str, key: &str| {
            sections
                .get(sec)
                .filter(|s| s.contains_key(key))
                .ok_or_else(|| format!("missing definition \"{key}\""))
        };
        let only = |sec: &str, key: &str| -> Result<String, String> {
            let s = section(sec, key)?;
            if s.len() != 1 {
                return Err(format!("only a single \"{key}\" definition is supported"));
            }
            Ok(s[key].value.clone())
        };
        let split = |v: &str| -> Vec<String> { v.split(',').map(|f| f.trim().to_owned()).collect() };

        let request = split(&only("r", "r")?);
        let policy = PolicyDefinition::try_from(split(&only("p", "p")?))
            .map_err(|e| format!("policy definition p {e}"))?;

        // casbin-rs loads g, g2, g3, ... until the first missing number.
        let mut roles = vec![];
        for (i, a) in sections.get("g").into_iter().flat_map(|d| (0..d.len()).map(move |i| (i, &d[&key("g", i)]))) {
            let parts = split(&a.value);
            roles.push(match parts.iter().map(String::as_str).collect::<Vec<_>>()[..] {
                ["_", "_"] => RoleDefinition::Grouping,
                ["_", "_", "_"] => RoleDefinition::GroupingWithDomain,
                _ => return Err(format!("role definition {} = {} is not supported", key("g", i), a.value)),
            });
        }

        let effect = match only("e", "e")?.trim() {
            "some(where (p_eft == allow))" => Effect::Allow,
            "some(where (p_eft == allow)) && !some(where (p_eft == deny))" => Effect::AllowAndNotDeny,
            "priority(p_eft) || deny" => Effect::Priority,
            "!some(where (p_eft == deny))" => Effect::DenyOverride,
            "subjectPriority(p_eft) || deny" => Effect::SubjectPriority,
            e => return Err(format!("policy effect {} is not supported", matcher::unescape(e))),
        };
        if effect == Effect::SubjectPriority && roles.is_empty() {
            return Err("subjectPriority requires role definition g".into());
        }

        let matcher = only("m", "m")?;
        if role_domain_wildcard.is_some() && !roles.iter().any(|r| r.has_domain()) {
            return Err("role_domain_wildcard requires a role definition with a domain".into());
        }
        let fields = std::iter::once(("p".to_owned(), policy.fields().to_vec()))
            .chain(roles.iter().enumerate().map(|(i, r)| (key("g", i), r.fields().iter().map(|f| f.to_string()).collect())))
            .collect();
        let mut m = Model {
            request,
            policy,
            roles,
            effect,
            matcher,
            fields,
            max_hierarchy_level,
            role_domain_wildcard: role_domain_wildcard.map(str::to_owned),
            expr: String::new(),
            check: String::new(),
        };
        m.expr = m.decision()?;
        m.check = format!("select {}", m.expr);
        Ok(m)
    }

    pub fn role(&self, gtype: &str) -> Option<RoleDefinition> {
        self.roles.get(index("g", gtype)?).copied()
    }

    /// Role definitions with their names (`g`, `g2`, ...).
    pub fn role_types(&self) -> impl Iterator<Item = (String, RoleDefinition)> + '_ {
        self.roles.iter().enumerate().map(|(i, r)| (key("g", i), *r))
    }

    /// Rule types: `p` followed by the role definitions.
    pub fn ptypes(&self) -> Vec<String> {
        std::iter::once("p".to_owned()).chain(self.role_types().map(|(g, _)| g)).collect()
    }

    pub fn field_names(&self, ptype: &str) -> Option<Vec<String>> {
        self.fields.get(ptype).cloned()
    }

    pub fn arity(&self, ptype: &str) -> Option<usize> {
        self.fields.get(ptype).map(Vec::len)
    }

    /// The wildcard domain, if role definition `g` is domain-scoped and one is configured.
    pub fn wildcard(&self, g: &str) -> Option<&str> {
        self.role_domain_wildcard.as_deref().filter(|_| self.role(g).is_some_and(RoleDefinition::has_domain))
    }
}

/// Prints the model as Casbin model config text.
impl fmt::Display for Model {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "[request_definition]\nr = {}\n", self.request.join(", "))?;
        writeln!(f, "[policy_definition]\np = {}", self.policy.fields().join(", "))?;
        if !self.roles.is_empty() {
            writeln!(f, "\n[role_definition]")?;
            for (g, r) in self.role_types() {
                writeln!(f, "{g} = {}", vec!["_"; r.fields().len()].join(", "))?;
            }
        }
        writeln!(f, "\n[policy_effect]\ne = {}\n", self.effect.expression())?;
        writeln!(f, "[matchers]\nm = {}", matcher::unescape(&self.matcher))
    }
}

/// Stands for the model name in SQL generated by `Model`; see `bind`.
pub const MODEL_NAME: &str = "{{model_name}}";

/// Fills in the model name of SQL generated by `Model`.
pub fn bind(sql: &str, name: &str) -> String {
    sql.replace(MODEL_NAME, name)
}

pub fn valid_model_name(name: &str) -> bool {
    let b = name.as_bytes();
    name.len() <= 32
        && b.first().is_some_and(u8::is_ascii_lowercase)
        && !name.ends_with('_')
        && !name.contains("__")
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

pub fn rule_table(model: &str) -> String {
    format!("casbin.rule_{model}")
}

pub fn rule_leaf(model: &str, ptype: &str) -> String {
    format!("casbin.rule_{model}__{ptype}")
}

pub fn closure_table(model: &str) -> String {
    format!("casbin.role_closure_{model}")
}

pub fn closure_leaf(model: &str, gtype: &str) -> String {
    format!("casbin.role_closure_{model}__{gtype}")
}

pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn check_name(name: &str) {
    if !valid_model_name(name) {
        error!(
            "invalid model name \"{name}\": use at most 32 lowercase letters, digits and single underscores, \
             starting with a letter"
        );
    }
}

fn compile(name: &str, conf: &str, max_hierarchy_level: i32, role_domain_wildcard: Option<&str>) -> Model {
    Model::new(conf, max_hierarchy_level, role_domain_wildcard)
        .unwrap_or_else(|e| error!("cannot compile model \"{name}\": {e}"))
}

fn create_objects(client: &mut SpiClient, name: &str, c: &Model) {
    for sql in c.ddl() {
        client.update(bind(&sql, name).as_str(), None, &[]).or_error();
    }
}

fn drop_objects(client: &mut SpiClient, name: &str) {
    client.update("delete from casbin.subject_level where model = $1", None, &[name.into()]).or_error();
    for t in [rule_table(name), closure_table(name)] {
        client.update(format!("drop table if exists {t}").as_str(), None, &[]).or_error();
    }
}

/// Parses and compiles a Casbin model; creates its rule/closure partitions, indexes,
/// statistics and triggers. Matchers are parsed by casbin-rs and translated to SQL: `&&`,
/// `||`, `!`, comparisons and `in` on r/p fields and literals, role calls (g, g2, ...),
/// keyMatch, and keyMatch2..5, regexMatch, globMatch, ipMatch (via casbin.casbin_match). All five
/// Casbin effects are supported, ordered as in casbin-go. Only policy type p is enforced; p2,
/// p3, ... are stored. eval(), attribute access, role-name matching functions and conditional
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
    check_name(model);
    let c = compile(model, conf, max_hierarchy_level, role_domain_wildcard);
    privileged(|| {
        Spi::connect_mut(|client| {
            if catalog::exists(client, model) {
                error!("model \"{model}\" already exists");
            }
            let compiled = JsonB(serde_json::to_value(&c).or_error());
            client
                .update(
                    "insert into casbin.model (name, conf, compiled, compiler_version) values ($1, $2, $3, $4)",
                    None,
                    &[model.into(), conf.into(), compiled.into(), COMPILER_VERSION.into()],
                )
                .or_error();
            create_objects(client, model, &c);
        })
    });
    catalog::invalidate();
}

/// Recompiles a model, keeping its rules; fails if they use a type the new model does not define.
#[pg_extern(volatile, security_definer)]
fn alter_model(
    conf: &str,
    model: default!(&str, "'default'"),
    max_hierarchy_level: default!(i32, 10),
    role_domain_wildcard: default!(Option<&str>, "NULL"),
) {
    check_name(model);
    let c = compile(model, conf, max_hierarchy_level, role_domain_wildcard);
    privileged(|| {
        Spi::connect_mut(|client| {
            let exists = !client
                .select("select 1 from casbin.model where name = $1", Some(1), &[model.into()])
                .or_error()
                .is_empty();
            if !exists {
                error!("model \"{model}\" does not exist");
            }
            let undefined = client
                .select(
                    "select string_agg(distinct ptype, ', ') from casbin.rule where model = $1 and ptype <> all($2)",
                    Some(1),
                    &[model.into(), c.ptypes().into()],
                )
                .or_error()
                .first()
                .get_one::<String>()
                .or_error();
            if let Some(pts) = undefined {
                error!("model \"{model}\" has rules of types not defined by the new model: {pts}");
            }
            client
                .update(
                    "create temp table pg_casbin_saved on commit drop as \
                     select id, ptype, v0, v1, v2, v3, v4, v5 from casbin.rule where model = $1",
                    None,
                    &[model.into()],
                )
                .or_error();
            drop_objects(client, model);
            let compiled = JsonB(serde_json::to_value(&c).or_error());
            client
                .update(
                    "update casbin.model set conf = $2, compiled = $3, compiler_version = $4, updated_at = now() \
                     where name = $1",
                    None,
                    &[model.into(), conf.into(), compiled.into(), COMPILER_VERSION.into()],
                )
                .or_error();
            create_objects(client, model, &c);
            client
                .update(
                    format!(
                        "insert into {} (id, ptype, v0, v1, v2, v3, v4, v5) \
                         select id, ptype, v0, v1, v2, v3, v4, v5 from pg_temp.pg_casbin_saved",
                        rule_table(model)
                    )
                    .as_str(),
                    None,
                    &[],
                )
                .or_error();
            client.update("drop table pg_temp.pg_casbin_saved", None, &[]).or_error();
        })
    });
    catalog::invalidate();
}

/// Drops a model and all of its rules.
#[pg_extern(volatile, security_definer)]
fn drop_model(model: &str) {
    check_name(model);
    privileged(|| {
        Spi::connect_mut(|client| {
            let deleted = client
                .update("delete from casbin.model where name = $1 returning 1", None, &[model.into()])
                .or_error()
                .len();
            if deleted == 0 {
                error!("model \"{model}\" does not exist");
            }
            drop_objects(client, model);
        })
    });
    catalog::invalidate();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::matcher::unescape;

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
        Model::new(conf, level, wildcard)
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
        assert_eq!(c.ptypes(), ["p", "g", "g2"]);
        assert!(c.check.contains("not exists"));
    }

    #[test]
    fn compiles_tenant_model() {
        let c = compile(TENANT, 10, Some("*")).unwrap();
        assert_eq!(c.effect, Effect::Priority);
        assert_eq!(c.ptypes(), ["p", "g"]);
        assert_eq!(c.arity("p"), Some(6));
        assert!(c.check.contains("c.dom in ($2, '*')"));
        assert!(c.check.contains("(p.v1 = any(array[$2, '*']::text[]))"), "{}", c.check);
        assert!(c.check.contains("casbin.rule_{{model_name}}__p"), "{}", c.check);
        let ddl: Vec<String> = c.ddl().iter().map(|s| bind(s, "ent")).collect();
        for stmt in [
            "create index on casbin.rule_ent__p (v1, v3, v0)",
            "create index on casbin.rule_ent__p (v3, v1, v0)",
            "create index on casbin.rule_ent__p (v0, v1, v3)",
            "create statistics on v1, v3, v0 from casbin.rule_ent__p",
            "create index on casbin.role_closure_ent__g (member, dom, role)",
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
        let conf = RBAC_DOM.replace("r.act == p.act", "r.act == p.act && r.sub != \"root\" && !(r.act in [\"purge\"])");
        assert!(compile(&conf, 10, None).is_ok());
        let conf = RBAC_DOM.replace("g = _, _, _", "g = _, _");
        assert!(compile(&conf, 10, Some("*")).unwrap_err().contains("role_domain_wildcard"));
    }

    #[test]
    fn unescapes_casbin_identifiers() {
        assert_eq!(unescape("|| r_sub == \"root\" && p2_eft"), "|| r.sub == \"root\" && p2.eft");
        assert_eq!(unescape("priority(p_eft) || deny_x"), "priority(p.eft) || deny_x");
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
            tokens.iter().map(|t| t.to_string()).collect(),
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
                row("r", "r", "sub, tenant, obj, act", &["r_sub", "r_tenant", "r_obj", "r_act"]),
            ]
        );
    }

    #[test]
    fn model_from_rbac() {
        let m = compile(RBAC, 10, None).unwrap();
        assert_eq!(m.request, ["sub", "obj", "act"]);
        assert_eq!(m.policy.fields(), ["sub", "obj", "act"]);
        assert_eq!(m.roles, [RoleDefinition::Grouping]);
        assert_eq!(m.effect, Effect::Allow);
        assert_eq!(m.matcher, "g(r_sub, p_sub) && r_obj == p_obj && r_act == p_act");
    }

    #[test]
    fn model_from_tenant_model() {
        let m = compile(TENANT_COMMENTED, 10, None).unwrap();
        assert_eq!(m.request, ["sub", "tenant", "obj", "act"]);
        assert_eq!(m.policy.fields().len(), 6);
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
        for dir in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/casbin-go/cases")).unwrap() {
            let conf = std::fs::read_to_string(dir.unwrap().path().join("model.conf")).unwrap();
            let m = compile(&conf, 10, None).unwrap();
            assert_eq!(compile(&m.to_string(), 10, None).unwrap(), m, "{conf}");
        }
    }

    #[test]
    fn rejects_unsupported_definitions() {
        let err = |conf: String| compile(&conf, 10, None).unwrap_err();
        assert!(err(RBAC.replace("g = _, _", "g = _, _, (_, _)")).contains("role definition g"));
        assert!(err(RBAC.replace("m = g(", "m2 = r.sub == p.sub\nm = g(")).contains("single \"m\""));
        assert!(err(RBAC.replace("p = sub, obj, act", "p = sub, obj, act\np2 = sub, obj")).contains("single \"p\""));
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
        assert!(valid_model_name("docs_v2"));
        for bad in ["", "Docs", "a__b", "a_", "1a", "a-b"] {
            assert!(!valid_model_name(bad), "{bad}");
        }
    }
}
