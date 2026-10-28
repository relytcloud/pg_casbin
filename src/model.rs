//! A Casbin model as pg_rbac supports it, read from casbin-rs's `DefaultModel`.

use crate::compile::matcher;
use casbin::Model as _;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Rule fields stored per rule (columns v0..v5), as in Casbin's SQL adapters.
const MAX_FIELDS: usize = 6;

/// A Casbin model config:
///
/// ```text
/// [request_definition]   r = sub, obj, act
/// [policy_definition]    p = sub, obj, act
/// [role_definition]      g = _, _              g2 = _, _, _
/// [policy_effect]        e = some(where (p.eft == allow))
/// [matchers]             m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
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
}

/// A policy definition such as `p = sub, obj, act`: 1 to 6 named fields, stored in columns
/// v0..v5 of rbac.rule.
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
    pub fn parse(conf: &str) -> Result<Model, String> {
        let m = pollster::block_on(casbin::DefaultModel::from_str(conf)).map_err(|e| e.to_string())?;
        Model::try_from(&m)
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

    /// Field names of `p` or a role definition; field i is stored in column v{i}.
    pub fn field_names(&self, ptype: &str) -> Option<Vec<String>> {
        if ptype == "p" {
            return Some(self.policy.fields().to_vec());
        }
        Some(self.role(ptype)?.fields().iter().map(|f| f.to_string()).collect())
    }

    pub fn arity(&self, ptype: &str) -> Option<usize> {
        self.field_names(ptype).map(|f| f.len())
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

impl TryFrom<&casbin::DefaultModel> for Model {
    type Error = String;

    fn try_from(m: &casbin::DefaultModel) -> Result<Model, String> {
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
        matcher::parse(&matcher)?;
        Ok(Model { request, policy, roles, effect, matcher })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            assertions(TENANT),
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
        let m = Model::parse(RBAC).unwrap();
        assert_eq!(m.request, ["sub", "obj", "act"]);
        assert_eq!(m.policy.fields(), ["sub", "obj", "act"]);
        assert_eq!(m.roles, [RoleDefinition::Grouping]);
        assert_eq!(m.field_names("g").unwrap(), ["member", "role"]);
        assert_eq!(m.effect, Effect::Allow);
        assert_eq!(m.matcher, "g(r_sub, p_sub) && r_obj == p_obj && r_act == p_act");
        assert_eq!(m.ptypes(), ["p", "g"]);
    }

    #[test]
    fn model_from_tenant_model() {
        let m = Model::parse(TENANT).unwrap();
        assert_eq!(m.request, ["sub", "tenant", "obj", "act"]);
        assert_eq!(m.role("g"), Some(RoleDefinition::GroupingWithDomain));
        assert_eq!(m.field_names("g").unwrap(), ["member", "role", "dom"]);
        assert_eq!(m.role("g2"), None);
        assert_eq!(m.field_names("p2"), None);
        assert_eq!(m.effect, Effect::Priority);
        assert_eq!(m.ptypes(), ["p", "g"]);
        assert_eq!(m.arity("p"), Some(6));
    }

    /// The model prints back as config text, which parses to the same model.
    #[test]
    fn model_prints_as_config() {
        let m = Model::parse(TENANT).unwrap();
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
            let m = Model::parse(&conf).unwrap();
            assert_eq!(Model::parse(&m.to_string()).unwrap(), m, "{conf}");
        }
    }

    #[test]
    fn rejects_unsupported_definitions() {
        let err = |conf: String| Model::parse(&conf).unwrap_err();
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
}
