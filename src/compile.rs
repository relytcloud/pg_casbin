//! Compiles a Casbin model into SQL templates over the model's rule/closure partitions.

use casbin::{DefaultModel, Model};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const COMPILER_VERSION: i32 = 2;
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
    pub matcher: Expr,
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
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Operand {
    R(usize),
    P(usize),
    Lit(String),
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Expr {
    And { args: Vec<Expr> },
    Or { args: Vec<Expr> },
    Eq { left: Operand, right: Operand },
    KeyMatch { key: Operand, pattern: Operand },
    Role { g: String, member: Operand, role: Operand, dom: Option<Operand> },
}

impl Expr {
    fn conjuncts(&self) -> &[Expr] {
        match self {
            Expr::And { args } => args,
            e => std::slice::from_ref(e),
        }
    }

    fn walk<'a>(&'a self, f: &mut impl FnMut(&'a Expr)) {
        f(self);
        if let Expr::And { args } | Expr::Or { args } = self {
            args.iter().for_each(|a| a.walk(f));
        }
    }

    fn join(and: bool, parts: Vec<Expr>) -> Expr {
        let mut args = vec![];
        for p in parts {
            match (and, p) {
                (true, Expr::And { args: a }) | (false, Expr::Or { args: a }) => args.extend(a),
                (_, p) => args.push(p),
            }
        }
        match (args.len(), and) {
            (1, _) => args.pop().unwrap(),
            (_, true) => Expr::And { args },
            (_, false) => Expr::Or { args },
        }
    }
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
        e => return Err(format!("policy effect {} is not supported", unescape(e))),
    };

    let matcher = Parser::new(&only("m", "m")?, &request, &policy, &roles)?.parse()?;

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
    let g = Gen { model, c: &c };
    let check = g.query(None).expect("check form always compiles");
    let set: BTreeMap<String, String> = (0..c.request.len())
        .filter_map(|i| Some((c.request[i].clone(), g.query(Some(i))?)))
        .collect();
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
    c.matcher.walk(&mut |e| {
        if let Expr::Eq { left, right } = e {
            for (a, b) in [(left, right), (right, left)] {
                if let (Operand::P(i), Operand::R(_)) = (a, b) {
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

struct Gen<'a> {
    model: &'a str,
    c: &'a Compiled,
}

impl Gen<'_> {
    /// Check query when `hole` is None, otherwise the set query for request field `hole`.
    fn query(&self, hole: Option<usize>) -> Option<String> {
        let p = rule_leaf(self.model, "p");
        let (from, out) = match hole {
            None => (format!("{p} p"), "1"),
            Some(h) => (format!("{p} p cross join lateral ({}) cand(v)", self.generator(h)?), "cand.v"),
        };
        let matched = self.sql(&self.c.matcher, hole);
        let field = |name: &str| self.c.policy.iter().position(|f| f == name).map(|i| format!("p.v{i}"));
        let rows = |eft_value: Option<&str>| match (field("eft"), eft_value) {
            (Some(e), Some(v)) => format!("select {out} from {from} where {e} = {} and {matched}", quote(v)),
            _ => format!("select {out} from {from} where {matched}"),
        };
        let (allow, deny) = (rows(Some("allow")), rows(Some("deny")));
        Some(match (self.c.effect, field("eft"), hole) {
            (Effect::AllowAndNotDeny, Some(_), None) => {
                format!("select exists ({allow}) and not exists ({deny})")
            }
            (Effect::AllowAndNotDeny, Some(_), Some(_)) => format!("({allow}) except ({deny})"),
            (Effect::Priority, Some(eft), _) => {
                let order = match field("priority") {
                    Some(pr) => format!("nullif({pr}, '')::int nulls last, p.id"),
                    None => "p.id".into(),
                };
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
        })
    }

    fn operand(&self, o: &Operand, hole: Option<usize>) -> String {
        match o {
            Operand::R(i) if Some(*i) == hole => "cand.v".into(),
            Operand::R(i) => format!("${}", i + 1),
            Operand::P(i) => format!("p.v{i}"),
            Operand::Lit(s) => quote(s),
        }
    }

    /// Condition on closure row `c` for the domain argument of a role check.
    fn dom(&self, g: &str, dom: &Option<Operand>, hole: Option<usize>) -> String {
        let d = dom.as_ref().map_or("''".into(), |d| self.operand(d, hole));
        match self.c.wildcard(g) {
            Some(w) => format!("c.dom in ({d}, {})", quote(w)),
            None => format!("c.dom = {d}"),
        }
    }

    fn sql(&self, e: &Expr, hole: Option<usize>) -> String {
        let join = |args: &[Expr], op: &str| {
            let parts: Vec<String> = args.iter().map(|a| self.sql(a, hole)).collect();
            format!("({})", parts.join(op))
        };
        match e {
            Expr::And { args } => join(args, " and "),
            Expr::Or { args } => join(args, " or "),
            Expr::Eq { left, right } => {
                format!("{} = {}", self.operand(left, hole), self.operand(right, hole))
            }
            Expr::KeyMatch { key, pattern } => {
                let (k, p) = (self.operand(key, hole), self.operand(pattern, hole));
                format!("({k} = {p} or (strpos({p}, '*') > 0 and starts_with({k}, left({p}, strpos({p}, '*') - 1))))")
            }
            Expr::Role { g, member, role, dom } => {
                let (m, r) = (self.operand(member, hole), self.operand(role, hole));
                format!(
                    "({m} = {r} or exists (select 1 from {} c where c.member = {m} and c.role = {r} and {}))",
                    closure_leaf(self.model, g),
                    self.dom(g, dom, hole)
                )
            }
        }
    }

    /// A row source of candidate values for request field `h`, derived from one top-level term.
    fn generator(&self, h: usize) -> Option<String> {
        let is_hole = |o: &Operand| *o == Operand::R(h);
        self.c.matcher.conjuncts().iter().find_map(|t| match t {
            Expr::Eq { left, right } if is_hole(left) && !is_hole(right) => {
                Some(format!("select {} as v", self.operand(right, None)))
            }
            Expr::Eq { left, right } if is_hole(right) && !is_hole(left) => {
                Some(format!("select {} as v", self.operand(left, None)))
            }
            Expr::Role { g, member, role, dom } if !dom.as_ref().is_some_and(is_hole) => {
                let (other, known, wanted) = if is_hole(member) && !is_hole(role) {
                    (role, "role", "member")
                } else if is_hole(role) && !is_hole(member) {
                    (member, "member", "role")
                } else {
                    return None;
                };
                let x = self.operand(other, None);
                Some(format!(
                    "select {x} as v union select c.{wanted} from {} c where c.{known} = {x} and {}",
                    closure_leaf(self.model, g),
                    self.dom(g, dom, None)
                ))
            }
            _ => None,
        })
    }
}

/// Undoes casbin-rs's `r.x` -> `r_x` rewriting for error messages.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ident = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(c);
        if !prev_ident && (c == 'r' || c == 'p') {
            while let Some(d) = chars.next_if(char::is_ascii_digit) {
                out.push(d);
            }
            if chars.next_if_eq(&'_').is_some() {
                out.push('.');
            }
        }
        prev_ident = c.is_ascii_alphanumeric() || c == '_';
    }
    out
}

#[derive(Debug, PartialEq, Clone)]
enum Tok {
    Ident(String),
    Str(String),
    EqEq,
    AndAnd,
    OrOr,
    LParen,
    RParen,
    Comma,
}

fn lex(s: &str) -> Result<Vec<Tok>, String> {
    let mut out = vec![];
    let mut it = s.char_indices().peekable();
    while let Some((i, ch)) = it.next() {
        match ch {
            c if c.is_whitespace() => {}
            '(' => out.push(Tok::LParen),
            ')' => out.push(Tok::RParen),
            ',' => out.push(Tok::Comma),
            '=' | '&' | '|' if it.peek().map(|p| p.1) == Some(ch) => {
                it.next();
                out.push(match ch {
                    '=' => Tok::EqEq,
                    '&' => Tok::AndAnd,
                    _ => Tok::OrOr,
                });
            }
            '"' => {
                let mut lit = String::new();
                loop {
                    match it.next() {
                        Some((_, '"')) => break,
                        Some((_, c)) => lit.push(c),
                        None => return Err("unterminated string literal in matcher".into()),
                    }
                }
                out.push(Tok::Str(lit));
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let mut id = c.to_string();
                while let Some(&(_, c)) = it.peek() {
                    if !(c.is_ascii_alphanumeric() || c == '_') {
                        break;
                    }
                    id.push(c);
                    it.next();
                }
                out.push(Tok::Ident(id));
            }
            _ => return Err(format!("matcher syntax not supported near \"{}\"", unescape(&s[i..]))),
        }
    }
    Ok(out)
}

struct Parser<'a> {
    toks: Vec<Tok>,
    pos: usize,
    request: &'a [String],
    policy: &'a [String],
    roles: &'a BTreeMap<String, usize>,
}

impl<'a> Parser<'a> {
    fn new(
        m: &str,
        request: &'a [String],
        policy: &'a [String],
        roles: &'a BTreeMap<String, usize>,
    ) -> Result<Self, String> {
        Ok(Parser { toks: lex(m)?, pos: 0, request, policy, roles })
    }

    fn parse(mut self) -> Result<Expr, String> {
        let e = self.disj()?;
        match self.toks.get(self.pos) {
            None => Ok(e),
            Some(t) => Err(format!("unexpected {t:?} in matcher")),
        }
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn eat(&mut self, t: &Tok) -> bool {
        let hit = self.peek() == Some(t);
        self.pos += hit as usize;
        hit
    }

    fn expect(&mut self, t: Tok) -> Result<(), String> {
        if self.eat(&t) {
            Ok(())
        } else {
            Err(format!("expected {t:?} in matcher, found {:?}", self.peek()))
        }
    }

    fn disj(&mut self) -> Result<Expr, String> {
        let mut parts = vec![self.conj()?];
        while self.eat(&Tok::OrOr) {
            parts.push(self.conj()?);
        }
        Ok(Expr::join(false, parts))
    }

    fn conj(&mut self) -> Result<Expr, String> {
        let mut parts = vec![self.atom()?];
        while self.eat(&Tok::AndAnd) {
            parts.push(self.atom()?);
        }
        Ok(Expr::join(true, parts))
    }

    fn atom(&mut self) -> Result<Expr, String> {
        if self.eat(&Tok::LParen) {
            let e = self.disj()?;
            self.expect(Tok::RParen)?;
            return Ok(e);
        }
        if let (Some(Tok::Ident(f)), Some(Tok::LParen)) = (self.peek(), self.toks.get(self.pos + 1)) {
            let f = f.clone();
            let arity = match (f.as_str(), self.roles.get(&f)) {
                (_, Some(&n)) => n,
                ("keyMatch", None) => 2,
                _ => return Err(format!("matcher function {f}() is not supported")),
            };
            self.pos += 2;
            let mut args = vec![self.operand()?];
            while self.eat(&Tok::Comma) {
                args.push(self.operand()?);
            }
            self.expect(Tok::RParen)?;
            if args.len() != arity {
                return Err(format!("{f}() takes {arity} arguments, got {}", args.len()));
            }
            let mut args = args.into_iter();
            let (a, b) = (args.next().unwrap(), args.next().unwrap());
            return Ok(if f == "keyMatch" && !self.roles.contains_key(&f) {
                Expr::KeyMatch { key: a, pattern: b }
            } else {
                Expr::Role { g: f, member: a, role: b, dom: args.next() }
            });
        }
        let left = self.operand()?;
        self.expect(Tok::EqEq)?;
        let right = self.operand()?;
        Ok(Expr::Eq { left, right })
    }

    fn operand(&mut self) -> Result<Operand, String> {
        let field = |prefix: &str, id: &str, fields: &[String]| {
            id.strip_prefix(prefix).and_then(|f| fields.iter().position(|x| x == f))
        };
        let t = self.peek().cloned();
        self.pos += 1;
        match t {
            Some(Tok::Str(s)) => Ok(Operand::Lit(s)),
            Some(Tok::Ident(id)) => {
                if let Some(i) = field("r_", &id, self.request) {
                    Ok(Operand::R(i))
                } else if let Some(i) = field("p_", &id, self.policy) {
                    Ok(Operand::P(i))
                } else {
                    Err(format!("unknown identifier {} in matcher", unescape(&id)))
                }
            }
            t => Err(format!("expected a field or string literal in matcher, found {t:?}")),
        }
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
        assert!(matches!(&c.matcher, Expr::And { args } if args.len() == 4));
        // Only sub is bound by a plain term; tenant/act may be '*' and obj is a pattern.
        assert_eq!(c.invertible, ["sub"]);
        assert!(c.templates.check.contains("c.dom in ($2, '*')"));
    }

    #[test]
    fn rejects_unsupported_matchers() {
        let conf = RBAC_DOM.replace("r.act == p.act", "keyMatch2(r.act, p.act)");
        assert!(compile("docs", &conf, 10, None).unwrap_err().contains("keyMatch2"));
        let conf = RBAC_DOM.replace("&& r.act == p.act", "&& !(r.act == p.act)");
        assert!(compile("docs", &conf, 10, None).unwrap_err().contains("not supported"));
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
