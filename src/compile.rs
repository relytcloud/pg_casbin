//! Compiles a Casbin model into SQL templates over the model's rule/closure partitions.

use casbin::{DefaultModel, Model};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const COMPILER_VERSION: i32 = 1;
const MAX_FIELDS: usize = 6;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Compiled {
    pub request: Vec<String>,
    /// Fields of policy type `p`; field i is stored in column v{i}.
    pub policy: Vec<String>,
    /// Role definition name -> arity (2, or 3 with domain).
    pub roles: BTreeMap<String, usize>,
    pub effect: Effect,
    pub matcher: Vec<Term>,
    pub max_hierarchy_level: i32,
    pub invertible: Vec<String>,
    pub templates: Templates,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Allow,
    AllowAndNotDeny,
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
pub enum Term {
    Eq { left: Operand, right: Operand },
    Role { g: String, member: Operand, role: Operand, dom: Option<Operand> },
}

/// `allow`/`deny` are row sources; a request is allowed iff allow is non-empty and deny is empty.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Rows {
    pub allow: String,
    pub deny: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Templates {
    /// Request fields bound to $1..$n.
    pub check: Rows,
    /// Keyed by request field left open; selects column `v` with the matching values.
    pub set: BTreeMap<String, Rows>,
}

impl Compiled {
    pub fn ptypes(&self) -> impl Iterator<Item = &str> {
        std::iter::once("p").chain(self.roles.keys().map(String::as_str))
    }

    pub fn arity(&self, ptype: &str) -> Option<usize> {
        match ptype {
            "p" => Some(self.policy.len()),
            g => self.roles.get(g).copied(),
        }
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

pub fn compile(model: &str, conf: &str, max_hierarchy_level: i32) -> Result<Compiled, String> {
    if max_hierarchy_level < 1 {
        return Err("max_hierarchy_level must be at least 1".into());
    }
    let m = pollster::block_on(DefaultModel::from_str(conf)).map_err(|e| e.to_string())?;
    let sections = m.get_model();
    let only = |sec: &str, key: &str| -> Result<String, String> {
        let s = sections.get(sec).ok_or_else(|| format!("missing section for \"{key}\""))?;
        if s.len() != 1 || !s.contains_key(key) {
            return Err(format!("only a single \"{key}\" definition is supported"));
        }
        Ok(s[key].value.clone())
    };
    let fields = |v: String| -> Vec<String> { v.split(',').map(|f| f.trim().to_owned()).collect() };

    let request = fields(only("r", "r")?);
    let policy = fields(only("p", "p")?);
    if policy.len() > MAX_FIELDS {
        return Err(format!("policy definition has more than {MAX_FIELDS} fields"));
    }

    let mut roles = BTreeMap::new();
    if let Some(gs) = sections.get("g") {
        for (key, a) in gs {
            let parts = fields(a.value.clone());
            if !parts.iter().all(|p| p == "_") || !(2..=3).contains(&parts.len()) {
                return Err(format!("role definition {key} = {} is not supported", a.value));
            }
            if key == "p" {
                return Err("role definition must not be named p".into());
            }
            roles.insert(key.clone(), parts.len());
        }
    }

    let effect = match only("e", "e")?.trim() {
        "some(where (p_eft == allow))" => Effect::Allow,
        "some(where (p_eft == allow)) && !some(where (p_eft == deny))" => Effect::AllowAndNotDeny,
        e => return Err(format!("policy effect {} is not supported", unescape(e))),
    };

    let matcher = Parser::new(&only("m", "m")?, &request, &policy, &roles)?.parse()?;

    let mut c = Compiled {
        request,
        policy,
        roles,
        effect,
        matcher,
        max_hierarchy_level,
        invertible: vec![],
        templates: Templates { check: Rows { allow: String::new(), deny: None }, set: BTreeMap::new() },
    };
    let g = Gen { model, c: &c };
    let check = g.rows(None);
    let mut set = BTreeMap::new();
    for (i, name) in c.request.iter().enumerate() {
        if let Some(rows) = g.rows(Some(i)) {
            set.insert(name.clone(), rows);
        }
    }
    c.templates = Templates { check: check.expect("check form always compiles"), set };
    c.invertible = c.templates.set.keys().cloned().collect();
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
    for t in &c.matcher {
        if let Term::Eq { left, right } = t {
            for (a, b) in [(left, right), (right, left)] {
                if let (Operand::P(i), Operand::R(_)) = (a, b) {
                    if !cols.contains(i) {
                        cols.push(*i);
                    }
                }
            }
        }
    }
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
pub fn closure_rebuild(model: &str, c: &Compiled, g: &str) -> [String; 2] {
    let leaf = closure_leaf(model, g);
    let dom = if c.roles[g] == 3 { "v2" } else { "''" };
    [
        format!("delete from {leaf}"),
        format!(
            "insert into {leaf} (model, gtype, dom, member, role, depth) \
             with recursive e as ( \
               select distinct v0 as member, v1 as role, {dom} as dom from {rules} where v0 <> v1 \
             ), c(member, role, dom, depth) as ( \
               select member, role, dom, 1 from e \
               union \
               select c.member, e.role, c.dom, c.depth + 1 from c \
               join e on e.member = c.role and e.dom = c.dom \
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
    /// Check form when `hole` is None, otherwise the set form for request field `hole`.
    fn rows(&self, hole: Option<usize>) -> Option<Rows> {
        let from = match hole {
            None => format!("select 1 from {} p", rule_leaf(self.model, "p")),
            Some(h) => format!(
                "select cand.v from {} p cross join lateral ({}) cand(v)",
                rule_leaf(self.model, "p"),
                self.generator(h)?
            ),
        };
        let terms: Vec<String> = self.c.matcher.iter().map(|t| self.term(t, hole)).collect();
        let eft = self.c.policy.iter().position(|f| f == "eft");
        let rows = |eft_value: Option<&str>| {
            let mut conds = vec![];
            if let (Some(k), Some(v)) = (eft, eft_value) {
                conds.push(format!("p.v{k} = {}", quote(v)));
            }
            conds.extend(terms.iter().cloned());
            if conds.is_empty() {
                from.clone()
            } else {
                format!("{from} where {}", conds.join(" and "))
            }
        };
        Some(Rows {
            allow: rows(Some("allow")),
            deny: match (self.c.effect, eft) {
                (Effect::AllowAndNotDeny, Some(_)) => Some(rows(Some("deny"))),
                _ => None,
            },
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

    fn dom(&self, dom: &Option<Operand>, hole: Option<usize>) -> String {
        dom.as_ref().map_or("''".into(), |d| self.operand(d, hole))
    }

    fn term(&self, t: &Term, hole: Option<usize>) -> String {
        match t {
            Term::Eq { left, right } => {
                format!("{} = {}", self.operand(left, hole), self.operand(right, hole))
            }
            Term::Role { g, member, role, dom } => {
                let (m, r) = (self.operand(member, hole), self.operand(role, hole));
                format!(
                    "({m} = {r} or exists (select 1 from {} c where c.member = {m} and c.role = {r} and c.dom = {}))",
                    closure_leaf(self.model, g),
                    self.dom(dom, hole)
                )
            }
        }
    }

    /// A row source of candidate values for request field `h`, derived from one matcher term.
    fn generator(&self, h: usize) -> Option<String> {
        let is_hole = |o: &Operand| *o == Operand::R(h);
        self.c.matcher.iter().find_map(|t| match t {
            Term::Eq { left, right } if is_hole(left) && !is_hole(right) => {
                Some(format!("select {} as v", self.operand(right, None)))
            }
            Term::Eq { left, right } if is_hole(right) && !is_hole(left) => {
                Some(format!("select {} as v", self.operand(left, None)))
            }
            Term::Role { g, member, role, dom } if !dom.as_ref().is_some_and(is_hole) => {
                let (other, known, wanted) = if is_hole(member) && !is_hole(role) {
                    (role, "role", "member")
                } else if is_hole(role) && !is_hole(member) {
                    (member, "member", "role")
                } else {
                    return None;
                };
                let x = self.operand(other, None);
                Some(format!(
                    "select {x} as v union select c.{wanted} from {} c where c.{known} = {x} and c.dom = {}",
                    closure_leaf(self.model, g),
                    self.dom(dom, None)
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
            '=' | '&' if it.peek().map(|p| p.1) == Some(ch) => {
                it.next();
                out.push(if ch == '=' { Tok::EqEq } else { Tok::AndAnd });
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

    fn parse(mut self) -> Result<Vec<Term>, String> {
        let mut out = vec![];
        self.conj(&mut out)?;
        match self.toks.get(self.pos) {
            None => Ok(out),
            Some(t) => Err(format!("unexpected {t:?} in matcher")),
        }
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<&Tok> {
        self.pos += 1;
        self.toks.get(self.pos - 1)
    }

    fn expect(&mut self, t: Tok) -> Result<(), String> {
        match self.next() {
            Some(n) if *n == t => Ok(()),
            n => Err(format!("expected {t:?} in matcher, found {n:?}")),
        }
    }

    fn conj(&mut self, out: &mut Vec<Term>) -> Result<(), String> {
        self.atom(out)?;
        while self.peek() == Some(&Tok::AndAnd) {
            self.pos += 1;
            self.atom(out)?;
        }
        Ok(())
    }

    fn atom(&mut self, out: &mut Vec<Term>) -> Result<(), String> {
        if self.peek() == Some(&Tok::LParen) {
            self.pos += 1;
            self.conj(out)?;
            return self.expect(Tok::RParen);
        }
        if let (Some(Tok::Ident(f)), Some(Tok::LParen)) = (self.peek(), self.toks.get(self.pos + 1)) {
            let g = f.clone();
            let arity = *self
                .roles
                .get(&g)
                .ok_or_else(|| format!("matcher function {g}() is not supported"))?;
            self.pos += 2;
            let mut args = vec![self.operand()?];
            while self.peek() == Some(&Tok::Comma) {
                self.pos += 1;
                args.push(self.operand()?);
            }
            self.expect(Tok::RParen)?;
            if args.len() != arity {
                return Err(format!("{g}() takes {arity} arguments, got {}", args.len()));
            }
            let mut args = args.into_iter();
            out.push(Term::Role {
                g,
                member: args.next().unwrap(),
                role: args.next().unwrap(),
                dom: args.next(),
            });
            return Ok(());
        }
        let left = self.operand()?;
        self.expect(Tok::EqEq)?;
        let right = self.operand()?;
        out.push(Term::Eq { left, right });
        Ok(())
    }

    fn operand(&mut self) -> Result<Operand, String> {
        let field = |prefix: &str, id: &str, fields: &[String]| {
            id.strip_prefix(prefix).and_then(|f| fields.iter().position(|x| x == f))
        };
        match self.next().cloned() {
            Some(Tok::Str(s)) => Ok(Operand::Lit(s)),
            Some(Tok::Ident(id)) => {
                if let Some(i) = field("r_", &id, self.request) {
                    Ok(Operand::R(i))
                } else if let Some(i) = field("p_", &id, self.policy) {
                    Ok(Operand::P(i))
                } else {
                    Err(format!("unknown identifier {} in matcher", id.replacen('_', ".", 1)))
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

    #[test]
    fn compiles_rbac_with_domains() {
        let c = compile("docs", RBAC_DOM, 10).unwrap();
        assert_eq!(c.request, ["sub", "dom", "obj", "act"]);
        assert_eq!(c.roles.get("g"), Some(&3));
        assert_eq!(c.effect, Effect::AllowAndNotDeny);
        assert_eq!(c.invertible, ["act", "dom", "obj", "sub"]);
        assert!(c.templates.check.deny.is_some());
    }

    #[test]
    fn rejects_unsupported_matchers() {
        let conf = RBAC_DOM.replace("&& r.act == p.act", "|| r.act == p.act");
        assert!(compile("docs", &conf, 10).unwrap_err().contains("not supported"));
        let conf = RBAC_DOM.replace("r.act == p.act", "keyMatch(r.act, p.act)");
        assert!(compile("docs", &conf, 10).unwrap_err().contains("keyMatch"));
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
