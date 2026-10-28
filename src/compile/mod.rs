//! Compiles a model into SQL over its rule and role-closure partitions.

mod decision;
mod ddl;
pub mod matcher;

pub use ddl::{closure_rebuild, ddl, subject_levels};

use crate::model::{Model, RoleDefinition};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ops::Deref;

pub const COMPILER_VERSION: i32 = 9;

/// A model with pg_rbac's options and the SQL generated for it; stored in rbac.model.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Compiled {
    #[serde(flatten)]
    pub model: Model,
    /// Field names per policy type and role definition, for rbac.get_policy/get_role.
    pub fields: BTreeMap<String, Vec<String>>,
    /// Role links in this domain apply in every domain.
    pub role_domain_wildcard: Option<String>,
    pub max_hierarchy_level: i32,
    pub templates: Templates,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Templates {
    /// Boolean expression deciding a request whose fields are $1..$n (never NULL); the
    /// planner hook inlines it in place of rbac.enforce().
    pub expr: String,
    /// `select <expr>`, run by rbac.enforce() itself.
    pub check: String,
}

impl Deref for Compiled {
    type Target = Model;

    fn deref(&self) -> &Model {
        &self.model
    }
}

impl Compiled {
    pub fn new(
        name: &str,
        model: Model,
        max_hierarchy_level: i32,
        role_domain_wildcard: Option<&str>,
    ) -> Result<Compiled, String> {
        if max_hierarchy_level < 1 {
            return Err("max_hierarchy_level must be at least 1".into());
        }
        if role_domain_wildcard.is_some() && !model.roles.iter().any(|r| r.has_domain()) {
            return Err("role_domain_wildcard requires a role definition with a domain".into());
        }
        let fields = model.ptypes().into_iter().map(|t| (t.clone(), model.field_names(&t).expect("listed"))).collect();
        let mut c = Compiled {
            model,
            fields,
            role_domain_wildcard: role_domain_wildcard.map(str::to_owned),
            max_hierarchy_level,
            templates: Templates { expr: String::new(), check: String::new() },
        };
        let expr = decision::expr(name, &c)?;
        c.templates = Templates { check: format!("select {expr}"), expr };
        Ok(c)
    }

    /// The wildcard domain, if role definition `g` is domain-scoped and one is configured.
    pub fn wildcard(&self, g: &str) -> Option<&str> {
        self.role_domain_wildcard.as_deref().filter(|_| self.role(g).is_some_and(RoleDefinition::has_domain))
    }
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
    format!("rbac.rule_{model}")
}

pub fn rule_leaf(model: &str, ptype: &str) -> String {
    format!("rbac.rule_{model}__{ptype}")
}

pub fn closure_table(model: &str) -> String {
    format!("rbac.role_closure_{model}")
}

pub fn closure_leaf(model: &str, gtype: &str) -> String {
    format!("rbac.role_closure_{model}__{gtype}")
}

pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

#[cfg(test)]
mod tests {
    use super::matcher::unescape;
    use super::*;
    use crate::model::Effect;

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

    fn compile(name: &str, conf: &str, level: i32, wildcard: Option<&str>) -> Result<Compiled, String> {
        Compiled::new(name, Model::parse(conf)?, level, wildcard)
    }

    #[test]
    fn compiles_rbac_with_domains() {
        let c = compile("docs", RBAC_DOM, 10, None).unwrap();
        assert_eq!(c.request, ["sub", "dom", "obj", "act"]);
        assert_eq!(c.role("g"), Some(RoleDefinition::GroupingWithDomain));
        assert_eq!(c.effect, Effect::AllowAndNotDeny);
        assert_eq!(c.fields["g2"], ["member", "role"]);
        assert!(c.templates.check.contains("not exists"));
    }

    #[test]
    fn compiles_tenant_model() {
        let c = compile("ent", TENANT, 10, Some("*")).unwrap();
        assert_eq!(c.effect, Effect::Priority);
        assert_eq!(c.ptypes(), ["p", "g"]);
        assert!(c.templates.check.contains("c.dom in ($2, '*')"));
        assert!(c.templates.check.contains("(p.v1 = any(array[$2, '*']::text[]))"), "{}", c.templates.check);
        let ddl = ddl("ent", &c);
        for stmt in [
            "create index on rbac.rule_ent__p (v1, v3, v0)",
            "create index on rbac.rule_ent__p (v3, v1, v0)",
            "create index on rbac.rule_ent__p (v0, v1, v3)",
            "create statistics on v1, v3, v0 from rbac.rule_ent__p",
            "create index on rbac.role_closure_ent__g (member, dom, role)",
        ] {
            assert!(ddl.iter().any(|s| s == stmt), "missing {stmt}: {ddl:#?}");
        }
    }

    #[test]
    fn rejects_unsupported_models() {
        let conf = RBAC_DOM.replace("r.act == p.act", "myFunc(r.act, p.act)");
        assert!(compile("docs", &conf, 10, None).unwrap_err().contains("myFunc"));
        let conf = RBAC_DOM.replace("r.act == p.act", "r.sub.Owner == p.sub");
        assert!(compile("docs", &conf, 10, None).unwrap_err().contains("ABAC"));
        let conf = RBAC_DOM.replace("r.act == p.act", "eval(p.act)");
        assert!(compile("docs", &conf, 10, None).unwrap_err().contains("eval"));
        let conf = RBAC_DOM.replace("r.act == p.act", "r.act == p.act && r.sub != \"root\" && !(r.act in [\"purge\"])");
        assert!(compile("docs", &conf, 10, None).is_ok());
        let conf = RBAC_DOM.replace("g = _, _, _", "g = _, _");
        assert!(compile("docs", &conf, 10, Some("*")).unwrap_err().contains("role_domain_wildcard"));
    }

    #[test]
    fn unescapes_casbin_identifiers() {
        assert_eq!(unescape("|| r_sub == \"root\" && p2_eft"), "|| r.sub == \"root\" && p2.eft");
        assert_eq!(unescape("priority(p_eft) || deny_x"), "priority(p.eft) || deny_x");
    }

    #[test]
    fn model_names() {
        assert!(valid_model_name("docs_v2"));
        for bad in ["", "Docs", "a__b", "a_", "1a", "a-b"] {
            assert!(!valid_model_name(bad), "{bad}");
        }
    }
}
