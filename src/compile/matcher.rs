//! Translates casbin-rs's matcher syntax tree (a rhai expression) into SQL over one rule row `p`.

use super::{closure_leaf, quote, Compiled};
use rhai::{Engine, Expr, FnCallExpr, Stmt, AST};

/// Casbin built-ins evaluated by rbac.casbin_match, i.e. by casbin-rs itself.
pub const BUILTINS: &[&str] =
    &["keyMatch2", "keyMatch3", "keyMatch4", "keyMatch5", "regexMatch", "globMatch", "ipMatch"];

/// A rule field, request field or string literal.
#[derive(Clone, Debug, PartialEq)]
pub enum Operand {
    R(usize),
    P(usize),
    Lit(String),
}

/// Parses an escaped matcher (`r.sub` already rewritten to `r_sub`) the way casbin-rs does.
pub fn parse(matcher: &str) -> Result<AST, String> {
    if matcher.contains("eval(") {
        return Err("matcher function eval() is not supported".into());
    }
    let ast = Engine::new_raw()
        .compile_expression(matcher)
        .map_err(|e| format!("cannot parse matcher: {e}"))?;
    match ast.statements() {
        [Stmt::Expr(_)] => Ok(ast),
        _ => Err("matcher must be a single expression".into()),
    }
}

pub fn root(ast: &AST) -> &Expr {
    match ast.statements() {
        [Stmt::Expr(e)] => e,
        _ => unreachable!("checked by parse"),
    }
}

pub fn walk<'a>(e: &'a Expr, f: &mut impl FnMut(&'a Expr)) {
    f(e);
    match e {
        Expr::And(xs, _) | Expr::Or(xs, _) => xs.iter().for_each(|x| walk(x, f)),
        Expr::Array(xs, _) => xs.iter().for_each(|x| walk(x, f)),
        Expr::FnCall(c, _) => c.args.iter().for_each(|x| walk(x, f)),
        _ => {}
    }
}

/// `left == right` written with the `==` operator.
pub fn equality(e: &Expr) -> Option<(&Expr, &Expr)> {
    match e {
        Expr::FnCall(c, _) if c.op_token.is_some() && c.name == "==" && c.args.len() == 2 => {
            Some((&c.args[0], &c.args[1]))
        }
        _ => None,
    }
}

pub fn operand(e: &Expr, c: &Compiled) -> Option<Operand> {
    let field = |prefix: &str, name: &str, fields: &[String]| {
        name.strip_prefix(prefix).and_then(|f| fields.iter().position(|x| x == f))
    };
    match e {
        Expr::StringConstant(s, _) => Some(Operand::Lit(s.to_string())),
        Expr::Variable(v, _, _) => {
            let name = v.1.as_str();
            field("r_", name, &c.request)
                .map(Operand::R)
                .or_else(|| field("p_", name, c.policy.fields()).map(Operand::P))
        }
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Ty {
    Bool,
    Text,
    Int,
}

/// Emits SQL for a matcher; request fields are bound to $1..$n.
pub struct Translator<'a> {
    pub model: &'a str,
    pub c: &'a Compiled,
}

/// `p.x == a || p.x == b || ...` with request fields or literals on the other side: the rule
/// column and its alternatives, which become one `= any(...)` index condition.
pub fn any_of(alternatives: &[Expr], c: &Compiled) -> Option<(Operand, Vec<Operand>)> {
    let mut col = None;
    let mut values = vec![];
    for alt in alternatives {
        let (l, r) = equality(alt)?;
        let (l, r) = (operand(l, c)?, operand(r, c)?);
        let (p, v) = match (&l, &r) {
            (Operand::P(_), Operand::R(_) | Operand::Lit(_)) => (l, r),
            (Operand::R(_) | Operand::Lit(_), Operand::P(_)) => (r, l),
            _ => return None,
        };
        if col.get_or_insert_with(|| p.clone()) != &p {
            return None;
        }
        values.push(v);
    }
    Some((col?, values))
}

/// The arguments of a call of a role definition.
pub fn role_args<'a>(e: &'a Expr, c: &Compiled) -> Option<&'a [Expr]> {
    match e {
        Expr::FnCall(f, _) if f.op_token.is_none() && c.role(f.name.as_str()).is_some() => Some(&f.args),
        _ => None,
    }
}

impl Translator<'_> {
    pub fn condition(&self, e: &Expr) -> Result<String, String> {
        self.typed(e, Ty::Bool)
    }

    pub fn operand(&self, o: &Operand) -> String {
        match o {
            Operand::R(i) => format!("${}", i + 1),
            Operand::P(i) => format!("p.v{i}"),
            Operand::Lit(s) => quote(s),
        }
    }

    /// Condition on closure row `c` for the domain argument of a role check.
    pub fn role_domain(&self, g: &str, dom: Option<&str>) -> String {
        let d = dom.unwrap_or("''");
        match self.c.wildcard(g) {
            Some(w) => format!("c.dom in ({d}, {})", quote(w)),
            None => format!("c.dom = {d}"),
        }
    }

    fn typed(&self, e: &Expr, want: Ty) -> Result<String, String> {
        let (sql, ty) = self.expr(e)?;
        if ty != want {
            return Err(format!("expected a {want:?} expression in matcher, found {ty:?}"));
        }
        Ok(sql)
    }

    fn expr(&self, e: &Expr) -> Result<(String, Ty), String> {
        match e {
            Expr::Or(xs, _) if any_of(xs, self.c).is_some() => {
                let (col, values) = any_of(xs, self.c).expect("checked");
                let values: Vec<String> = values.iter().map(|v| self.operand(v)).collect();
                Ok((format!("({} = any(array[{}]::text[]))", self.operand(&col), values.join(", ")), Ty::Bool))
            }
            Expr::And(xs, _) | Expr::Or(xs, _) => {
                let op = if matches!(e, Expr::And(..)) { " and " } else { " or " };
                let parts = xs.iter().map(|x| self.condition(x)).collect::<Result<Vec<_>, _>>()?;
                Ok((format!("({})", parts.join(op)), Ty::Bool))
            }
            Expr::BoolConstant(b, _) => Ok((b.to_string(), Ty::Bool)),
            Expr::IntegerConstant(i, _) => Ok((i.to_string(), Ty::Int)),
            Expr::StringConstant(s, _) => Ok((quote(s), Ty::Text)),
            Expr::Variable(v, _, _) => match operand(e, self.c) {
                Some(o) => Ok((self.operand(&o), Ty::Text)),
                None => Err(format!("unknown identifier {} in matcher", unescape(&v.1))),
            },
            Expr::FnCall(f, _) => self.call(f),
            Expr::Dot(..) => Err("attribute access in matcher (ABAC) is not supported".into()),
            other => Err(format!("matcher expression {other:?} is not supported")),
        }
    }

    fn call(&self, f: &FnCallExpr) -> Result<(String, Ty), String> {
        let (name, args) = (f.name.as_str(), &f.args[..]);
        let text = |i: usize| self.typed(&args[i], Ty::Text);
        if f.op_token.is_some() {
            return match (name, args.len()) {
                ("!", 1) => Ok((format!("(not {})", self.condition(&args[0])?), Ty::Bool)),
                ("==" | "!=" | "<" | "<=" | ">" | ">=", 2) => {
                    let (l, lt) = self.expr(&args[0])?;
                    let (r, rt) = self.expr(&args[1])?;
                    if lt != rt {
                        return Err(format!("cannot compare {lt:?} with {rt:?} in matcher"));
                    }
                    let op = match name {
                        "==" => "=",
                        "!=" => "<>",
                        o => o,
                    };
                    let collate = if lt == Ty::Text && op != "=" && op != "<>" { " collate \"C\"" } else { "" };
                    Ok((format!("({l}{collate} {op} {r})"), Ty::Bool))
                }
                _ => Err(format!("matcher operator {name} is not supported")),
            };
        }
        if let Some(arity) = self.c.role(name).map(|r| r.fields().len()) {
            let g = name;
            if args.len() != arity {
                return Err(format!("{g}() takes {arity} arguments, got {}", args.len()));
            }
            let (m, r) = (text(0)?, text(1)?);
            let dom = if arity == 3 { Some(text(2)?) } else { None };
            let (closure, dom) = (closure_leaf(self.model, g), self.role_domain(g, dom.as_deref()));
            // When one side does not depend on the rule, list what it reaches with an
            // uncorrelated subquery the planner turns into a join.
            let rule_bound = |a: &Expr| !matches!(operand(a, self.c), Some(Operand::R(_) | Operand::Lit(_)));
            let sql = match (rule_bound(&args[0]), rule_bound(&args[1])) {
                (false, true) => format!(
                    "({r} in (select {m} union all select c.role from {closure} c where c.member = {m} and {dom}))"
                ),
                (true, false) => format!(
                    "({m} in (select {r} union all select c.member from {closure} c where c.role = {r} and {dom}))"
                ),
                _ => format!(
                    "({m} = {r} or exists (select 1 from {closure} c where c.member = {m} and c.role = {r} and {dom}))"
                ),
            };
            return Ok((sql, Ty::Bool));
        }
        match (name, args.len()) {
            ("contains", 2) => match &args[0] {
                Expr::Array(items, _) => {
                    let x = text(1)?;
                    let items = items.iter().map(|i| self.typed(i, Ty::Text)).collect::<Result<Vec<_>, _>>()?;
                    Ok((format!("({x} = any(array[{}]::text[]))", items.join(", ")), Ty::Bool))
                }
                _ => Err("`in` is only supported with an array literal".into()),
            },
            ("keyMatch", 2) => {
                let (k, p) = (text(0)?, text(1)?);
                Ok((
                    format!("({k} = {p} or (strpos({p}, '*') > 0 and starts_with({k}, left({p}, strpos({p}, '*') - 1))))"),
                    Ty::Bool,
                ))
            }
            (f, 2) if BUILTINS.contains(&f) => {
                Ok((format!("rbac.casbin_match({}, {}, {})", quote(f), text(0)?, text(1)?), Ty::Bool))
            }
            _ => Err(format!("matcher function {name}() is not supported")),
        }
    }
}

/// Undoes casbin-rs's `r.x` -> `r_x` rewriting for error messages.
pub fn unescape(s: &str) -> String {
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
