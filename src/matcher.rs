//! Translates casbin-rs's matcher syntax tree (a rhai expression) into SQL over one rule row `p`.

use crate::EXTSCHEMA;
use crate::model::Model;
use crate::pg::Quote;
use pgrx::pg_extern;
use rhai::{Engine, Expr, FnCallExpr, Stmt};

/// A leaf of a matcher that names one value: the bound request field `R(i)` (`r.obj` with
/// `r = sub, obj, act` is `R(1)`, SQL parameter `$2`), the rule field `P(i)` (`p.obj` is `P(1)`,
/// column `p.v1`), or a string literal.
#[derive(Clone, Debug, PartialEq)]
pub enum Operand {
    R(usize),
    P(usize),
    Lit(String),
}

/// Parses an escaped matcher (`r.sub` already rewritten to `r_sub`) the way casbin-rs does, into
/// its single expression.
pub fn parse(matcher: &str) -> Result<Expr, Error> {
    if matcher.contains("eval(") {
        return Err(Error::Eval);
    }
    let ast = Engine::new_raw().compile_expression(matcher)?;
    match ast.statements() {
        // TODO: move the expression out instead of cloning once rhai's AST exposes its statements
        // by value (e.g. a public `take_statements`); `statements_mut` is crate-private in 1.27.
        [Stmt::Expr(e)] => Ok(e.as_ref().clone()),
        _ => Err(Error::NotSingleExpression),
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

/// Why a matcher cannot be translated to SQL.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("matcher function eval() is not supported")]
    Eval,
    #[error("cannot parse matcher: {0}")]
    Parse(#[from] rhai::ParseError),
    #[error("matcher must be a single expression")]
    NotSingleExpression,
    #[error("unknown identifier {0} in matcher")]
    UnknownIdentifier(String),
    #[error("attribute access in matcher (ABAC) is not supported")]
    AttributeAccess,
    #[error("matcher expression {0} is not supported")]
    UnsupportedExpression(String),
    #[error("matcher operator {0} is not supported")]
    UnsupportedOperator(String),
    #[error("matcher function {0}() is not supported")]
    UnsupportedFunction(String),
    #[error("`in` is only supported with an array literal")]
    InWithoutArray,
    #[error("{role}() takes {arity} arguments, got {got}")]
    RoleArity {
        role: String,
        arity: usize,
        got: usize,
    },
    #[error("expected a {want:?} expression in matcher, found {found:?}")]
    TypeMismatch { want: Ty, found: Ty },
    #[error("cannot compare {0:?} with {1:?} in matcher")]
    IncomparableTypes(Ty, Ty),
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Ty {
    Bool,
    Text,
    Int,
}

/// A deparsed SQL expression and its type.
struct Sql {
    sql: String,
    ty: Ty,
}

impl Sql {
    fn new(sql: String, ty: Ty) -> Sql {
        Sql { sql, ty }
    }

    fn into_bool(self) -> Result<String, Error> {
        self.into_type(Ty::Bool)
    }

    fn into_text(self) -> Result<String, Error> {
        self.into_type(Ty::Text)
    }

    fn into_type(self, want: Ty) -> Result<String, Error> {
        if self.ty != want {
            return Err(Error::TypeMismatch {
                want,
                found: self.ty,
            });
        }
        Ok(self.sql)
    }
}

/// Matcher syntax that deparses to SQL over one rule row `p`, with request fields bound to $1..$n.
trait Deparse {
    fn deparse(&self, m: &Model) -> Result<Sql, Error>;
}

impl Model {
    /// The matcher as a condition on one rule row `p`, with request fields bound to $1..$n.
    pub(crate) fn rule_condition(&self) -> Result<String, Error> {
        self.deparse(&parse(&self.matcher)?)?.into_bool()
    }

    fn deparse<E: Deparse>(&self, el: &E) -> Result<Sql, Error> {
        el.deparse(self)
    }

    /// Resolves `e` to the request field, rule field or literal it names, if any.
    pub(crate) fn resolve(&self, e: &Expr) -> Option<Operand> {
        let field = |prefix: &str, name: &str, fields: &[String]| {
            name.strip_prefix(prefix)
                .and_then(|f| fields.iter().position(|x| x == f))
        };
        match e {
            Expr::StringConstant(s, _) => Some(Operand::Lit(s.to_string())),
            Expr::Variable(v, _, _) => {
                let name = v.1.as_str();
                field("r_", name, &self.request)
                    .map(Operand::R)
                    .or_else(|| field("p_", name, &self.policy).map(Operand::P))
            }
            _ => None,
        }
    }

    /// Recognizes a group of `||` conditions that can be transformed to `= any(...)`. For example,
    /// `p.x == a || p.x == b || c == p.x` can be transformed to `p.x = any(array[a, b, c])` when
    /// every alternative compares the same rule field with a request field or string literal.
    /// Returns the rule field and the values.
    pub(crate) fn any_of(&self, alternatives: &[Expr]) -> Option<(Operand, Vec<Operand>)> {
        let (col, values) = alternatives.iter().try_fold(
            (None, Vec::with_capacity(alternatives.len())),
            |(col, mut values), alt| {
                let (l, r) = equality(alt)?;
                let ((p @ Operand::P(_), v @ (Operand::R(_) | Operand::Lit(_)))
                | (v @ (Operand::R(_) | Operand::Lit(_)), p @ Operand::P(_))) =
                    (self.resolve(l)?, self.resolve(r)?)
                else {
                    return None;
                };
                if col.as_ref().is_some_and(|c| *c != p) {
                    return None;
                }
                values.push(v);
                Some((Some(p), values))
            },
        )?;
        Some((col?, values))
    }
}

impl Deparse for Operand {
    fn deparse(&self, _: &Model) -> Result<Sql, Error> {
        let sql = match self {
            Operand::R(i) => format!("${}", i + 1),
            Operand::P(i) => format!("p.v{i}"),
            Operand::Lit(s) => s.quoted(),
        };
        Ok(Sql::new(sql, Ty::Text))
    }
}

impl Deparse for Expr {
    fn deparse(&self, m: &Model) -> Result<Sql, Error> {
        match self {
            Expr::Or(xs, _) if let Some((col, values)) = m.any_of(xs) => {
                let values = values
                    .iter()
                    .map(|v| m.deparse(v).and_then(Sql::into_text))
                    .collect::<Result<Vec<_>, _>>()?;
                let col = m.deparse(&col)?.into_text()?;
                Ok(Sql::new(
                    format!("({col} = any(array[{}]::text[]))", values.join(", ")),
                    Ty::Bool,
                ))
            }
            Expr::And(xs, _) | Expr::Or(xs, _) => {
                let op = if matches!(self, Expr::And(..)) {
                    " and "
                } else {
                    " or "
                };
                let parts = xs
                    .iter()
                    .map(|x| m.deparse(x).and_then(Sql::into_bool))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Sql::new(format!("({})", parts.join(op)), Ty::Bool))
            }
            Expr::BoolConstant(b, _) => Ok(Sql::new(b.to_string(), Ty::Bool)),
            Expr::IntegerConstant(i, _) => Ok(Sql::new(i.to_string(), Ty::Int)),
            Expr::StringConstant(s, _) => Ok(Sql::new(s.quoted(), Ty::Text)),
            Expr::Variable(v, _, _) => match m.resolve(self) {
                Some(o) => m.deparse(&o),
                None => Err(Error::UnknownIdentifier(v.1.unescaped())),
            },
            Expr::FnCall(f, _) => m.deparse(f.as_ref()),
            Expr::Dot(..) => Err(Error::AttributeAccess),
            other => Err(Error::UnsupportedExpression(format!("{other:?}"))),
        }
    }
}

impl Deparse for FnCallExpr {
    fn deparse(&self, m: &Model) -> Result<Sql, Error> {
        let (name, args) = (self.name.as_str(), &self.args[..]);
        let text = |i: usize| m.deparse(&args[i]).and_then(Sql::into_text);

        // unary, binary ops
        if self.op_token.is_some() {
            return match (name, args.len()) {
                ("!", 1) => Ok(Sql::new(
                    format!("(not {})", m.deparse(&args[0])?.into_bool()?),
                    Ty::Bool,
                )),
                ("==" | "!=" | "<" | "<=" | ">" | ">=", 2) => {
                    let (l, r) = (m.deparse(&args[0])?, m.deparse(&args[1])?);
                    if l.ty != r.ty {
                        return Err(Error::IncomparableTypes(l.ty, r.ty));
                    }
                    let op = match name {
                        "==" => "=",
                        "!=" => "<>",
                        o => o,
                    };
                    let collate = if l.ty == Ty::Text && op != "=" && op != "<>" {
                        " collate \"C\""
                    } else {
                        ""
                    };
                    Ok(Sql::new(
                        format!("({}{collate} {op} {})", l.sql, r.sql),
                        Ty::Bool,
                    ))
                }
                _ => Err(Error::UnsupportedOperator(name.to_owned())),
            };
        }

        // g(member, role) through the role closure
        if let Some(arity) = m.role(name).map(|r| r.fields().len()) {
            let g = name;
            if args.len() != arity {
                return Err(Error::RoleArity {
                    role: g.to_owned(),
                    arity,
                    got: args.len(),
                });
            }
            let (member, role) = (text(0)?, text(1)?);
            let dom = if arity == 3 { Some(text(2)?) } else { None };
            let closure = m.closure_leaf_name(g);
            let d = dom.as_deref().unwrap_or("''");
            let dom = match m.wildcard(g) {
                Some(w) => format!("c.dom in ({d}, {})", w.quoted()),
                None => format!("c.dom = {d}"),
            };
            let rule_bound =
                |a: &Expr| !matches!(m.resolve(a), Some(Operand::R(_) | Operand::Lit(_)));
            let sql = match (rule_bound(&args[0]), rule_bound(&args[1])) {
                (false, true) => format!(
                    "({role} in (select {member} union all select c.role from {closure} c where c.member = {member} and {dom}))"
                ),
                (true, false) => format!(
                    "({member} in (select {role} union all select c.member from {closure} c where c.role = {role} and {dom}))"
                ),
                _ => format!(
                    "({member} = {role} or exists (select 1 from {closure} c where c.member = {member} and c.role = {role} and {dom}))"
                ),
            };
            return Ok(Sql::new(sql, Ty::Bool));
        }

        // Other built-in functions
        match (name, args.len()) {
            // rhai parses `x in [a, b, ...]` as `contains([a, b, ...], x)`
            ("contains", 2) => match &args[0] {
                Expr::Array(items, _) => {
                    let x = text(1)?;
                    let items = items
                        .iter()
                        .map(|i| m.deparse(i).and_then(Sql::into_text))
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(Sql::new(
                        format!("({x} = any(array[{}]::text[]))", items.join(", ")),
                        Ty::Bool,
                    ))
                }
                _ => Err(Error::InWithoutArray),
            },
            // `keyMatch(key, pattern)`: a `*` in pattern matches the rest of key
            ("keyMatch", 2) => {
                let (k, p) = (text(0)?, text(1)?);
                Ok(Sql::new(
                    format!(
                        "({k} = {p} or (strpos({p}, '*') > 0 and starts_with({k}, left({p}, strpos({p}, '*') - 1))))"
                    ),
                    Ty::Bool,
                ))
            }
            // Built-ins without a native SQL form call casbin-rs through the SQL function named
            // after them in snake case (see `builtins!`): keyMatch2 is pgcasbin.key_match2.
            (
                f @ ("keyMatch2" | "keyMatch3" | "keyMatch4" | "keyMatch5" | "regexMatch"
                | "globMatch" | "ipMatch"),
                2,
            ) => {
                let function = f.chars().fold(format!("{EXTSCHEMA}."), |mut function, c| {
                    if c.is_ascii_uppercase() {
                        function.push('_');
                    }
                    function.push(c.to_ascii_lowercase());
                    function
                });
                Ok(Sql::new(
                    format!("{function}({}, {})", text(0)?, text(1)?),
                    Ty::Bool,
                ))
            }
            _ => Err(Error::UnsupportedFunction(name.to_owned())),
        }
    }
}

/// Defines a SQL function per Casbin built-in, evaluated by casbin-rs's function of the same
/// name. Matchers translate keyMatch to SQL instead, so it can use indexes.
macro_rules! builtins {
    ($($function:ident),* $(,)?) => {$(
        #[doc = concat!("casbin-rs's `", stringify!($function), "(key, pattern)`.")]
        #[pg_extern(immutable, parallel_safe)]
        fn $function(key: &str, pattern: &str) -> bool {
            casbin::function_map::$function(key, pattern)
        }
    )*};
}

builtins!(
    key_match,
    key_match2,
    key_match3,
    key_match4,
    key_match5,
    regex_match,
    glob_match,
    ip_match,
);

/// Undoes casbin-rs's `r.x` -> `r_x` rewriting, for error messages and config text.
pub trait Unescape {
    fn unescaped(&self) -> String;
}

impl Unescape for str {
    fn unescaped(&self) -> String {
        let mut out = String::with_capacity(self.len());
        let mut prev_ident = false;
        let mut chars = self.chars().peekable();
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
}
