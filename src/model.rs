//! A Casbin model as pg_rbac supports it, read from casbin-rs's `DefaultModel`.

use crate::compile::matcher;
use casbin::Model as _;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Rule fields stored per rule (columns v0..v5), as in Casbin's SQL adapters.
const MAX_FIELDS: usize = 6;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Model {
    pub request: Vec<String>,
    /// Field names of every policy type and role definition (`member, role[, dom]`); field i is
    /// stored in column v{i}. Only policy type `p` is enforced; p2, ... are stored.
    pub fields: BTreeMap<String, Vec<String>>,
    /// Role definition name -> arity (2, or 3 with domain).
    pub roles: BTreeMap<String, usize>,
    pub effect: Effect,
    /// Matcher as escaped by casbin-rs (`r.sub` -> `r_sub`); see `matcher::parse`.
    pub matcher: String,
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

impl Model {
    pub fn parse(conf: &str) -> Result<Model, String> {
        let m =
            pollster::block_on(casbin::DefaultModel::from_str(conf)).map_err(|e| e.to_string())?;
        Model::try_from(&m)
    }

    /// Fields of the enforced policy type `p`.
    pub fn policy(&self) -> &[String] {
        &self.fields["p"]
    }

    /// Policy types (p first) followed by role definitions.
    pub fn ptypes(&self) -> impl Iterator<Item = &str> {
        let policies = self.fields.keys().filter(|t| !self.roles.contains_key(*t));
        let (p, rest): (Vec<_>, Vec<_>) = policies.partition(|t| *t == "p");
        p.into_iter()
            .chain(rest)
            .chain(self.roles.keys())
            .map(String::as_str)
    }

    pub fn arity(&self, ptype: &str) -> Option<usize> {
        self.fields.get(ptype).map(Vec::len)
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
        let split =
            |v: &str| -> Vec<String> { v.split(',').map(|f| f.trim().to_owned()).collect() };

        let request = split(&only("r", "r")?);
        let mut fields = BTreeMap::new();
        for (key, a) in section("p", "p")? {
            let f = split(&a.value);
            if f.len() > MAX_FIELDS {
                return Err(format!(
                    "policy definition {key} has more than {MAX_FIELDS} fields"
                ));
            }
            fields.insert(key.clone(), f);
        }

        let mut roles = BTreeMap::new();
        for (key, a) in sections.get("g").into_iter().flatten() {
            let parts = split(&a.value);
            if !parts.iter().all(|p| p == "_") || !(2..=3).contains(&parts.len()) {
                return Err(format!(
                    "role definition {key} = {} is not supported",
                    a.value
                ));
            }
            if fields.contains_key(key) {
                return Err(format!(
                    "{key} is defined both as a policy and as a role definition"
                ));
            }
            roles.insert(key.clone(), parts.len());
            let names = ["member", "role", "dom"][..parts.len()]
                .iter()
                .map(|n| n.to_string())
                .collect();
            fields.insert(key.clone(), names);
        }

        let effect = match only("e", "e")?.trim() {
            "some(where (p_eft == allow))" => Effect::Allow,
            "some(where (p_eft == allow)) && !some(where (p_eft == deny))" => {
                Effect::AllowAndNotDeny
            }
            "priority(p_eft) || deny" => Effect::Priority,
            "!some(where (p_eft == deny))" => Effect::DenyOverride,
            "subjectPriority(p_eft) || deny" => Effect::SubjectPriority,
            e => {
                return Err(format!(
                    "policy effect {} is not supported",
                    matcher::unescape(e)
                ))
            }
        };
        if effect == Effect::SubjectPriority && !roles.contains_key("g") {
            return Err("subjectPriority requires role definition g".into());
        }

        let matcher = only("m", "m")?;
        matcher::parse(&matcher)?;
        Ok(Model {
            request,
            fields,
            roles,
            effect,
            matcher,
        })
    }
}
