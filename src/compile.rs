//! Compiles a Casbin model into SQL templates over the model's rule/closure partitions.

use crate::translate::{self, conjuncts, equality, operand, role_call, unescape, Operand, Translator};
use casbin::{DefaultModel, Model};
use rhai::Expr;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const COMPILER_VERSION: i32 = 3;
const MAX_FIELDS: usize = 6;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Compiled {
    pub request: Vec<String>,
    /// Fields of the enforced policy type `p`; field i is stored in column v{i}.
    pub policy: Vec<String>,
    /// Other policy types (p2, ...) -> arity; stored but not enforced.
    pub stored: BTreeMap<String, usize>,
    /// Role definition name -> arity (2, or 3 with domain).
    pub roles: BTreeMap<String, usize>,
    /// Role links in this domain apply in every domain.
    pub role_domain_wildcard: Option<String>,
    pub effect: Effect,
    /// Matcher as escaped by casbin-rs (`r.sub` -> `r_sub`); parsed again with `translate::parse`.
    pub matcher: String,
    pub max_hierarchy_level: i32,
    pub invertible: Vec<String>,
    pub templates: Templates,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Allow,
    AllowAndNotDeny,
    Priority,
    DenyOverride,
    SubjectPriority,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Templates {
    /// Returns one boolean; request fields are bound to $1..$n.
    pub check: String,
    /// Keyed by the request field left open; returns the allowed values as column `v`.
    pub set: BTreeMap<String, String>,
}

impl Compiled {
    pub fn ptypes(&self) -> impl Iterator<Item = &str> {
        std::iter::once("p")
            .chain(self.stored.keys().map(String::as_str))
            .chain(self.roles.keys().map(String::as_str))
    }

    pub fn arity(&self, ptype: &str) -> Option<usize> {
        match ptype {
            "p" => Some(self.policy.len()),
            t => self.stored.get(t).or_else(|| self.roles.get(t)).copied(),
        }
    }

    /// The wildcard domain, if role definition `g` is domain-scoped and one is configured.
    pub fn wildcard(&self, g: &str) -> Option<&str> {
        self.role_domain_wildcard.as_deref().filter(|_| self.roles[g] == 3)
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

pub fn compile(
    model: &str,
    conf: &str,
    max_hierarchy_level: i32,
    role_domain_wildcard: Option<&str>,
) -> Result<Compiled, String> {
    if max_hierarchy_level < 1 {
        return Err("max_hierarchy_level must be at least 1".into());
    }
    let m = pollster::block_on(DefaultModel::from_str(conf)).map_err(|e| e.to_string())?;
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
    let fields = |v: &str| -> Vec<String> { v.split(',').map(|f| f.trim().to_owned()).collect() };

    let request = fields(&only("r", "r")?);
    let mut policy = vec![];
    let mut stored = BTreeMap::new();
    for (key, a) in section("p", "p")? {
        let f = fields(&a.value);
        if f.len() > MAX_FIELDS {
            return Err(format!("policy definition {key} has more than {MAX_FIELDS} fields"));
        }
        if key == "p" {
            policy = f;
        } else {
            stored.insert(key.clone(), f.len());
        }
    }

    let mut roles = BTreeMap::new();
    if let Some(gs) = sections.get("g") {
        for (key, a) in gs {
            let parts = fields(&a.value);
            if !parts.iter().all(|p| p == "_") || !(2..=3).contains(&parts.len()) {
                return Err(format!("role definition {key} = {} is not supported", a.value));
            }
            roles.insert(key.clone(), parts.len());
        }
    }
    if role_domain_wildcard.is_some() && !roles.values().any(|&n| n == 3) {
        return Err("role_domain_wildcard requires a role definition with a domain".into());
    }

    let effect = match only("e", "e")?.trim() {
        "some(where (p_eft == allow))" => Effect::Allow,
        "some(where (p_eft == allow)) && !some(where (p_eft == deny))" => Effect::AllowAndNotDeny,
        "priority(p_eft) || deny" => Effect::Priority,
        "!some(where (p_eft == deny))" => Effect::DenyOverride,
        "subjectPriority(p_eft) || deny" => Effect::SubjectPriority,
        e => return Err(format!("policy effect {} is not supported", unescape(e))),
    };
    if effect == Effect::SubjectPriority && !roles.contains_key("g") {
        return Err("subjectPriority requires role definition g".into());
    }

    let matcher = only("m", "m")?;
    let ast = translate::parse(&matcher)?;

    let mut c = Compiled {
        request,
        policy,
        stored,
        roles,
        role_domain_wildcard: role_domain_wildcard.map(str::to_owned),
        effect,
        matcher,
        max_hierarchy_level,
        invertible: vec![],
        templates: Templates { check: String::new(), set: BTreeMap::new() },
    };
    let g = Gen { model, c: &c, root: translate::root(&ast) };
    let check = g.query(None)?.expect("check form always compiles");
    let mut set = BTreeMap::new();
    for (i, name) in c.request.iter().enumerate() {
        if let Some(q) = g.query(Some(i))? {
            set.insert(name.clone(), q);
        }
    }
    c.invertible = set.keys().cloned().collect();
    c.templates = Templates { check, set };
    Ok(c)
}

/// DDL that creates the model's partitions, indexes and triggers.
pub fn ddl(model: &str, c: &Compiled) -> Vec<String> {
    let rule = rule_table(model);
    let closure = closure_table(model);
    let m = quote(model);
    let mut out = vec![
        format!("create table {rule} partition of rbac.rule for values in ({m}) partition by list (ptype)"),
        format!("alter table {rule} alter column model set default {m}"),
        format!("create table {closure} partition of rbac.role_closure for values in ({m}) partition by list (gtype)"),
    ];
    let mut triggered = vec![rule.clone()];
    for pt in c.ptypes() {
        let leaf = rule_leaf(model, pt);
        out.push(format!("create table {leaf} partition of {rule} for values in ({})", quote(pt)));
        triggered.push(leaf);
    }
    for g in c.roles.keys() {
        out.push(format!(
            "create table {} partition of {closure} for values in ({})",
            closure_leaf(model, g),
            quote(g)
        ));
    }
    let mut cols: Vec<usize> = vec![];
    let ast = translate::parse(&c.matcher).expect("compiled matcher parses");
    translate::walk(translate::root(&ast), &mut |e| {
        if let Some((l, r)) = equality(e) {
            let (l, r) = (operand(l, c), operand(r, c));
            for (a, b) in [(&l, &r), (&r, &l)] {
                if let (Some(Operand::P(i)), Some(Operand::R(_))) = (a, b) {
                    if !cols.contains(i) {
                        cols.push(*i);
                    }
                }
            }
        }
    });
    if !cols.is_empty() {
        let cols: Vec<String> = cols.iter().map(|i| format!("v{i}")).collect();
        out.push(format!("create index on {} ({})", rule_leaf(model, "p"), cols.join(", ")));
    }
    for t in triggered {
        out.push(format!(
            "create trigger rule_changed after insert or update or delete on {t} \
             for each statement execute function rbac.rule_changed({m})"
        ));
        out.push(format!(
            "create trigger rule_truncated after truncate on {t} \
             for each statement execute function rbac.rule_changed({m})"
        ));
    }
    out
}

/// Statements that recompute the closure of role definition `g` up to the hierarchy limit.
/// With a wildcard domain W, a path may mix W-links with links of one concrete domain.
pub fn closure_rebuild(model: &str, c: &Compiled, g: &str) -> [String; 2] {
    let leaf = closure_leaf(model, g);
    let dom = if c.roles[g] == 3 { "v2" } else { "''" };
    let (link, next_dom) = match c.wildcard(g) {
        Some(w) => {
            let w = quote(w);
            (
                format!("(e.dom = c.dom or e.dom = {w} or c.dom = {w})"),
                format!("case when c.dom = {w} then e.dom else c.dom end"),
            )
        }
        None => ("e.dom = c.dom".to_owned(), "c.dom".to_owned()),
    };
    [
        format!("delete from {leaf}"),
        format!(
            "insert into {leaf} (model, gtype, dom, member, role, depth) \
             with recursive e as ( \
               select distinct v0 as member, v1 as role, {dom} as dom from {rules} where v0 <> v1 \
             ), c(member, role, dom, depth) as ( \
               select member, role, dom, 1 from e \
               union \
               select c.member, e.role, {next_dom}, c.depth + 1 from c \
               join e on e.member = c.role and {link} \
               where c.depth < {max} \
             ) \
             select {m}, {gq}, dom, member, role, min(depth) from c \
             where member <> role group by dom, member, role",
            rules = rule_leaf(model, g),
            max = c.max_hierarchy_level,
            m = quote(model),
            gq = quote(g),
        ),
    ]
}

/// Statements that recompute rbac.subject_level the way casbin-go orders subjects: BFS levels
/// from the roots of g per literal domain; with several paths the deepest wins; members never
/// reached from a root (cycles) get level 1.
pub fn subject_levels(model: &str, c: &Compiled) -> [String; 2] {
    let m = quote(model);
    let dom = if c.roles["g"] == 3 { "v2" } else { "''" };
    [
        format!("delete from rbac.subject_level where model = {m}"),
        format!(
            "insert into rbac.subject_level (model, dom, name, level) \
             with recursive e as ( \
               select distinct v0 as child, v1 as parent, {dom} as dom from {rules} \
             ), nodes as ( \
               select dom, child as name from e union select dom, parent from e \
             ), walk(dom, name, level) as ( \
               select n.dom, n.name, 0 from nodes n \
               where not exists (select 1 from e where e.dom = n.dom and e.child = n.name) \
               union \
               select w.dom, e.child, w.level + 1 from walk w \
               join e on e.dom = w.dom and e.parent = w.name where w.level < 64 \
             ) \
             select {m}, n.dom, n.name, \
               coalesce((select max(w.level) from walk w where w.dom = n.dom and w.name = n.name), 1) \
             from nodes n",
            rules = rule_leaf(model, "g"),
        ),
    ]
}

struct Gen<'a> {
    model: &'a str,
    c: &'a Compiled,
    root: &'a Expr,
}

impl Gen<'_> {
    fn tr(&self, hole: Option<usize>) -> Translator<'_> {
        Translator { model: self.model, c: self.c, hole, empty_policy: false }
    }

    /// Check query when `hole` is None, otherwise the set query for request field `hole`
    /// (None if that field cannot be enumerated).
    fn query(&self, hole: Option<usize>) -> Result<Option<String>, String> {
        let p = rule_leaf(self.model, "p");
        if hole.is_some() && self.c.effect == Effect::DenyOverride {
            return Ok(None);
        }
        let (from, out) = match hole {
            None => (format!("{p} p"), "1"),
            Some(h) => match self.generator(h) {
                Some(g) => (format!("{p} p cross join lateral ({g}) cand(v)"), "cand.v"),
                None => return Ok(None),
            },
        };
        let matched = self.tr(hole).condition(self.root)?;
        let field = |name: &str| self.c.policy.iter().position(|f| f == name).map(|i| format!("p.v{i}"));
        let rows = |eft_value: Option<&str>| match (field("eft"), eft_value) {
            (Some(e), Some(v)) => format!("select {out} from {from} where {e} = {} and {matched}", quote(v)),
            _ => format!("select {out} from {from} where {matched}"),
        };
        let (allow, deny) = (rows(Some("allow")), rows(Some("deny")));
        let q = match (self.c.effect, field("eft"), hole) {
            (Effect::DenyOverride, Some(_), _) => format!("select not exists ({deny})"),
            (Effect::DenyOverride, None, _) => "select true".into(),
            (Effect::AllowAndNotDeny, Some(_), None) => {
                format!("select exists ({allow}) and not exists ({deny})")
            }
            (Effect::AllowAndNotDeny, Some(_), Some(_)) => format!("({allow}) except ({deny})"),
            (Effect::Priority | Effect::SubjectPriority, Some(eft), _) => {
                let mut keys = vec![];
                if let Some(pr) = field("priority") {
                    keys.push(format!("nullif({pr}, '')::int nulls last"));
                }
                if self.c.effect == Effect::SubjectPriority {
                    let dom = field("dom").unwrap_or_else(|| "''".into());
                    keys.push(format!(
                        "coalesce((select l.level from rbac.subject_level l \
                         where l.model = {} and l.dom = {dom} and l.name = p.v0), 0) desc",
                        quote(self.model)
                    ));
                }
                keys.push("p.id".into());
                let order = keys.join(", ");
                let decided = format!("{eft} in ('allow', 'deny') and {matched}");
                match hole {
                    None => format!(
                        "select coalesce((select {eft} = 'allow' from {from} where {decided} \
                         order by {order} limit 1), false)"
                    ),
                    Some(_) => format!(
                        "select v from (select distinct on (cand.v) cand.v as v, {eft} = 'allow' as allowed \
                         from {from} where {decided} order by cand.v, {order}) s where allowed"
                    ),
                }
            }
            (_, _, None) => format!("select exists ({allow})"),
            (_, _, Some(_)) => format!("select distinct v from ({allow}) s(v)"),
        };
        if hole.is_some() {
            return Ok(Some(q));
        }
        // With no p rules casbin-rs evaluates the matcher once against an all-empty rule.
        let empty = match self.c.effect {
            Effect::DenyOverride => "true".into(),
            _ => Translator { empty_policy: true, ..self.tr(None) }.condition(self.root)?,
        };
        Ok(Some(format!("select case when exists (select 1 from {p}) then ({q}) else {empty} end")))
    }

    /// A row source of candidate values for request field `h`, derived from one top-level term.
    fn generator(&self, h: usize) -> Option<String> {
        let tr = self.tr(None);
        let hole = Some(Operand::R(h));
        conjuncts(self.root).into_iter().find_map(|t| {
            if let Some((l, r)) = equality(t) {
                let (l, r) = (operand(l, self.c), operand(r, self.c));
                return match (&l, &r) {
                    (a, Some(b)) if *a == hole && r != hole => Some(format!("select {} as v", tr.operand(b))),
                    (Some(a), b) if *b == hole && l != hole => Some(format!("select {} as v", tr.operand(a))),
                    _ => None,
                };
            }
            let (g, args) = role_call(t, self.c)?;
            let ops: Vec<Operand> = args.iter().map(|a| operand(a, self.c)).collect::<Option<_>>()?;
            let (member, role, dom) = (&ops[0], &ops[1], ops.get(2));
            if dom.is_some_and(|d| Some(d.clone()) == hole) {
                return None;
            }
            let (other, known, wanted) = if Some(member.clone()) == hole && Some(role.clone()) != hole {
                (role, "role", "member")
            } else if Some(role.clone()) == hole && Some(member.clone()) != hole {
                (member, "member", "role")
            } else {
                return None;
            };
            let x = tr.operand(other);
            let dom = dom.map(|d| tr.operand(d));
            Some(format!(
                "select {x} as v union select c.{wanted} from {} c where c.{known} = {x} and {}",
                closure_leaf(self.model, g),
                tr.role_domain(g, dom.as_deref())
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
p2 = sub, tenant, obj
[role_definition]
g = _, _, _
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = (r.tenant == p.tenant || p.tenant == \"*\") && (r.act == p.act || p.act == \"*\") && keyMatch(r.obj, p.obj) && g(r.sub, p.sub, r.tenant)
";

    #[test]
    fn compiles_rbac_with_domains() {
        let c = compile("docs", RBAC_DOM, 10, None).unwrap();
        assert_eq!(c.request, ["sub", "dom", "obj", "act"]);
        assert_eq!(c.roles.get("g"), Some(&3));
        assert_eq!(c.effect, Effect::AllowAndNotDeny);
        assert_eq!(c.invertible, ["act", "dom", "obj", "sub"]);
        assert!(c.templates.check.contains("not exists"));
    }

    #[test]
    fn compiles_tenant_model() {
        let c = compile("ent", TENANT, 10, Some("*")).unwrap();
        assert_eq!(c.effect, Effect::Priority);
        assert_eq!(c.stored.get("p2"), Some(&3));
        assert_eq!(c.ptypes().collect::<Vec<_>>(), ["p", "p2", "g"]);
        let ast = translate::parse(&c.matcher).unwrap();
        assert_eq!(conjuncts(translate::root(&ast)).len(), 4);
        // Only sub is bound by a plain term; tenant/act may be '*' and obj is a pattern.
        assert_eq!(c.invertible, ["sub"]);
        assert!(c.templates.check.contains("c.dom in ($2, '*')"));
    }

    #[test]
    fn rejects_unsupported_matchers() {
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
