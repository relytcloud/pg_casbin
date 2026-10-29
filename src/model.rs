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

    // Options passed to casbin.create_model/alter_model.
    /// Role links followed at most.
    pub max_hierarchy_level: i32,
    /// Role links in this domain apply in every domain.
    pub role_domain_wildcard: Option<String>,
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

/// Parses a role definition's value, e.g. `_, _`.
impl TryFrom<&str> for RoleDefinition {
    type Error = String;

    fn try_from(value: &str) -> Result<RoleDefinition, String> {
        match value.split(',').map(str::trim).collect::<Vec<_>>()[..] {
            ["_", "_"] => Ok(RoleDefinition::Grouping),
            ["_", "_", "_"] => Ok(RoleDefinition::GroupingWithDomain),
            _ => Err(format!("\"{value}\" is not supported")),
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
        conf: &str,
        max_hierarchy_level: i32,
        role_domain_wildcard: Option<&str>,
    ) -> Result<Model, String> {
        if max_hierarchy_level < 1 {
            return Err("max_hierarchy_level must be at least 1".into());
        }
        let m =
            pollster::block_on(casbin::DefaultModel::from_str(conf)).map_err(|e| e.to_string())?;
        let sections = m.get_model();
        // The value of definition `key`, the only one in its section: `sub, obj, act` for `r`.
        let definition = |key: &str| -> Result<&str, String> {
            let section = sections
                .get(key)
                .filter(|s| s.contains_key(key))
                .ok_or_else(|| format!("missing definition \"{key}\""))?;
            if section.len() != 1 {
                return Err(format!("only a single \"{key}\" definition is supported"));
            }
            Ok(&section[key].value)
        };
        let field_names = |value: &str| -> Vec<String> {
            value.split(',').map(|f| f.trim().to_owned()).collect()
        };

        let request = field_names(definition("r")?);
        let policy = field_names(definition("p")?);
        if policy.len() > MAX_FIELDS {
            return Err(format!(
                "policy definition p has {} fields, at most {MAX_FIELDS} are supported",
                policy.len()
            ));
        }

        // casbin-rs loads g, g2, g3, ... until the first missing number.
        let roles = sections
            .get("g")
            .into_iter()
            .flat_map(|d| {
                (0..d.len()).map(move |i| {
                    let g = key("g", i);
                    RoleDefinition::try_from(d[&g].value.as_str())
                        .map_err(|e| format!("role definition {g} {e}"))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let e = matcher::unescape(definition("e")?.trim());
        let effect: Effect = e
            .parse()
            .map_err(|_| format!("policy effect {e} is not supported"))?;
        if effect == Effect::SubjectPriority && roles.is_empty() {
            return Err("subjectPriority requires role definition g".into());
        }

        let matcher = definition("m")?.to_owned();
        if role_domain_wildcard.is_some() && !roles.iter().any(|r| r.has_domain()) {
            return Err("role_domain_wildcard requires a role definition with a domain".into());
        }
        let mut m = Model {
            request,
            policy,
            roles,
            effect,
            matcher,
            expr: String::new(),
            max_hierarchy_level,
            role_domain_wildcard: role_domain_wildcard.map(str::to_owned),
        };
        m.expr = m.decision()?;
        Ok(m)
    }

    /// `select <expr>`, run by casbin.enforce() and inlined by the planner hook.
    pub fn check(&self) -> String {
        format!("select {}", self.expr)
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
    pub fn ptypes(&self) -> Vec<String> {
        std::iter::once("p".to_owned())
            .chain(self.role_types().map(|(g, _)| g))
            .collect()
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
                    .map(|f| f.to_string())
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
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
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

fn compile(
    name: &str,
    conf: &str,
    max_hierarchy_level: i32,
    role_domain_wildcard: Option<&str>,
) -> Model {
    Model::new(conf, max_hierarchy_level, role_domain_wildcard)
        .unwrap_or_else(|e| error!("cannot compile model \"{name}\": {e}"))
}

fn create_objects(client: &mut SpiClient, name: &str, c: &Model) {
    for sql in c.ddl() {
        client
            .update(bind(&sql, name).as_str(), None, &[])
            .or_error();
    }
}

fn drop_objects(client: &mut SpiClient, name: &str) {
    client
        .update(
            "delete from casbin.subject_level where model = $1",
            None,
            &[name.into()],
        )
        .or_error();
    for t in [rule_table(name), closure_table(name)] {
        client
            .update(format!("drop table if exists {t}").as_str(), None, &[])
            .or_error();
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
            if catalog::load_compiled(client, model).is_some() {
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
                .select(
                    "select 1 from casbin.model where name = $1",
                    Some(1),
                    &[model.into()],
                )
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
            client
                .update("drop table pg_temp.pg_casbin_saved", None, &[])
                .or_error();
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
                .update(
                    "delete from casbin.model where name = $1 returning 1",
                    None,
                    &[model.into()],
                )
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
        assert!(c.expr.contains("not exists"));
    }

    #[test]
    fn compiles_tenant_model() {
        let c = compile(TENANT, 10, Some("*")).unwrap();
        assert_eq!(c.effect, Effect::Priority);
        assert_eq!(c.ptypes(), ["p", "g"]);
        assert_eq!(c.arity("p"), Some(6));
        assert!(c.expr.contains("c.dom in ($2, '*')"));
        assert!(
            c.expr.contains("(p.v1 = any(array[$2, '*']::text[]))"),
            "{}",
            c.expr
        );
        assert!(
            c.expr.contains("casbin.rule_{{model_name}}__p"),
            "{}",
            c.expr
        );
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
        let conf = RBAC_DOM.replace(
            "r.act == p.act",
            "r.act == p.act && r.sub != \"root\" && !(r.act in [\"purge\"])",
        );
        assert!(compile(&conf, 10, None).is_ok());
        let conf = RBAC_DOM.replace("g = _, _, _", "g = _, _");
        assert!(compile(&conf, 10, Some("*"))
            .unwrap_err()
            .contains("role_domain_wildcard"));
    }

    #[test]
    fn unescapes_casbin_identifiers() {
        assert_eq!(
            unescape("|| r_sub == \"root\" && p2_eft"),
            "|| r.sub == \"root\" && p2.eft"
        );
        assert_eq!(
            unescape("priority(p_eft) || deny_x"),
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
        assert_eq!(m.ptypes(), ["p", "g", "g2"]);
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
        assert!(err(RBAC.replace("m = g(", "m2 = r.sub == p.sub\nm = g(")).contains("single \"m\""));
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
        assert!(valid_model_name("docs_v2"));
        for bad in ["", "Docs", "a__b", "a_", "1a", "a-b"] {
            assert!(!valid_model_name(bad), "{bad}");
        }
    }
}
