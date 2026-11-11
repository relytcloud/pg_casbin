//! pgcasbin.enforce: casbin-rs's matcher syntax tree (a rhai expression) translated into SQL over
//! one rule row `p`, combined over the p rules by the policy effect.

use crate::EXTSCHEMA;
use crate::model::{Context, Effect, Field, Key, Matcher, Model, Token};
use crate::pg::Quote;
use crate::roles::ClosureRows;
use itertools::Itertools;
use pgrx::datum::DatumWithOid;
use pgrx::prelude::*;
use pgrx::{FromDatum, Internal, JsonB, PgList};
use rhai::{Engine, Expr, FnCallExpr, Stmt};
use std::borrow::Cow;
use std::fmt;
use std::hash::Hash;
use std::ops::{BitAnd, BitOr, Not};

/// ```sql
/// pgcasbin.enforce(
///   request text[],
///   model text default 'default',
///   context text default '',
///   r text default '', p text default '', e text default '', m text default ''
/// ) returns bool
/// ```
///
/// Like Casbin's `NewEnforceContext(context)`, the request is checked with definitions
/// `r{context}`, `p{context}`, `e{context}`, `m{context}`; `r` .. `m` name one of them instead.
///
/// Planner hook should rewrite this UDF to inline SQL. But we leave this per-row implementation as fallback.
#[pg_extern(stable, parallel_safe, cost = 1000)]
fn enforce(
    request: Option<Array<&str>>,
    model: default!(Option<&str>, "'default'"),
    context: default!(Option<&str>, "''"),
    r: default!(Option<&str>, "''"),
    p: default!(Option<&str>, "''"),
    e: default!(Option<&str>, "''"),
    m: default!(Option<&str>, "''"),
) -> Result<bool, crate::Error> {
    let (Some(request), Some(model), Some(context), Some(r), Some(p), Some(e), Some(m)) =
        (request, model, context, r, p, e, m)
    else {
        return Ok(false);
    };
    let array = request.into_array_type();
    // SAFETY: `array` is the detoasted argument, valid for this call.
    let (ndim, values) = unsafe {
        (
            (*array).ndim,
            Vec::<Option<String>>::from_datum(pg_sys::Datum::from(array), false),
        )
    };
    (ndim <= 1).ok_or(crate::Error::MultidimensionalRequest)?;
    let Some(Some(values)) = values.map(|values| values.into_iter().collect::<Option<Vec<_>>>())
    else {
        return Ok(false);
    };
    let fields: Vec<&str> = values.iter().map(String::as_str).collect();
    crate::pg::privileged(|| {
        let c =
            Model::cached(model)?.ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
        let enforce_context = c.context(context, [r, p, e, m])?;
        let expected = c.requests[enforce_context.r].len();
        (fields.len() == expected).ok_or_else(|| crate::Error::RequestFields {
            model: model.to_owned(),
            expected,
            got: fields.len(),
        })?;
        c.enforce(enforce_context, &fields)
    })
}

/// ```sql
/// pgcasbin._candidates(
///   model text, context text[], field int, request jsonb, valid_for text, estimate bigint
/// ) returns setof text
/// ```
///
/// The values that request field `field` (from 0) may take to be allowed in enforce context
/// `context` (`[context, r, p, e, m]` as enforce takes them), listed from the rules (see
/// `compile_candidates_query`), given the other fields in `request`: a string for a value, an array
/// for one of a few values. With `valid_for` other than 'text', only those a value of that type
/// is written as.
/// Inlined enforce reads it when pgcasbin.candidate_form is 'srf'. The planner expects `estimate`
/// rows, the count when the query was planned.
#[pg_extern(stable, parallel_safe, name = "_candidates", support = candidates_support)]
fn candidates(
    model: &str,
    context: Vec<String>,
    field: i32,
    request: JsonB,
    valid_for: &str,
    estimate: i64,
) -> Result<SetOfIterator<'static, String>, crate::Error> {
    let _ = estimate;
    let known = crate::candidates::request_from_json(request);
    let values = crate::pg::privileged(|| {
        let c =
            Model::cached(model)?.ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
        let names: Vec<&str> = context.iter().map(String::as_str).collect();
        let [context, r, p, e, m] = names[..] else {
            panic!("context lists context, r, p, e and m");
        };
        let enforce_context = c.context(context, [r, p, e, m])?;
        let field = usize::try_from(field).expect("a field index");
        let queries = crate::candidates::candidate_queries(&c, enforce_context, field, &known)
            .expect("enforce lists only fields it can list");
        let candidates_query = queries.list_query.as_str();
        let candidates_query = if valid_for == "text" {
            Cow::Borrowed(candidates_query)
        } else {
            Cow::Owned(format!(
                "SELECT v FROM ({key_candidates_query}) candidates",
                key_candidates_query =
                    crate::candidates::key_candidates_query(candidates_query, valid_for)
            ))
        };
        Spi::connect(|client| {
            let args: Vec<DatumWithOid> = known
                .iter()
                .map(|k| match k {
                    Some(crate::candidates::Known::Value(v)) => Some(v.as_str()).into(),
                    _ => None::<&str>.into(),
                })
                .collect();
            client
                .select(&*candidates_query, None, &args)?
                .map(|row| row.get::<String>(1))
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(crate::Error::from)
    })?;
    Ok(SetOfIterator::new(values.into_iter().flatten()))
}

/// Planner support for pgcasbin._candidates: its rows are its constant `estimate` argument.
#[pg_extern(immutable, parallel_safe, name = "_candidates_support")]
fn candidates_support(request: Internal) -> Internal {
    // SAFETY: Postgres passes a planner support request node.
    let handled = unsafe {
        request
            .unwrap()
            .and_then(|d| set_candidate_rows(d.cast_mut_ptr()))
    };
    // A null pointer, not SQL NULL, tells Postgres the request is not handled.
    Internal::from(Some(pg_sys::Datum::from(
        handled.unwrap_or(std::ptr::null_mut()),
    )))
}

/// The arguments of pgcasbin._candidates(), by position.
#[derive(Clone, Copy)]
enum CandidatesArg {
    Estimate = 5,
}

/// Sets the rows of a SupportRequestRows for a pgcasbin._candidates call to its constant
/// `estimate` argument; returns the request if it did.
unsafe fn set_candidate_rows(node: *mut pg_sys::Node) -> Option<*mut pg_sys::Node> {
    if (*node).type_ != pg_sys::NodeTag::T_SupportRequestRows {
        return None;
    }
    let request = node.cast::<pg_sys::SupportRequestRows>();
    let call = (*request).node;
    if (*call).type_ != pg_sys::NodeTag::T_FuncExpr {
        return None;
    }
    let args = PgList::<pg_sys::Node>::from_pg((*call.cast::<pg_sys::FuncExpr>()).args);
    let estimate = args
        .get_ptr(CandidatesArg::Estimate as usize)
        .filter(|a| (**a).type_ == pg_sys::NodeTag::T_Const)?
        .cast::<pg_sys::Const>();
    (*request).rows = i64::from_datum((*estimate).constvalue, (*estimate).constisnull)? as f64;
    Some(node)
}

/// A leaf of a matcher that names one value: the bound request field `R(i)` (`r.obj` with
/// `r = sub, obj, act` is `R(1)`, SQL parameter `$2`), the rule field `P(i)` (`p.obj` is `P(1)`,
/// column `p.v1`), or a string literal.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Operand<'expr> {
    R(usize),
    P(usize),
    Literal(&'expr str),
}

/// A parsed matcher, which derefs to its single expression.
pub struct Parsed(rhai::AST);

impl std::ops::Deref for Parsed {
    type Target = Expr;

    fn deref(&self) -> &Expr {
        match self.0.statements() {
            [Stmt::Expr(e)] => e,
            _ => unreachable!("parse keeps single expressions"),
        }
    }
}

/// Parses an escaped matcher (`r.sub` already rewritten to `r_sub`) the way casbin-rs does.
pub fn parse(matcher: &str) -> Result<Parsed, Error> {
    if matcher.contains("eval(") {
        return Err(Error::Eval);
    }
    let ast = Engine::new_raw().compile_expression(matcher)?;
    match ast.statements() {
        [Stmt::Expr(_)] => Ok(Parsed(ast)),
        _ => Err(Error::NotSingleExpression),
    }
}

/// `root` and every expression in it, parents before children.
pub fn walk(root: &Expr) -> impl Iterator<Item = &Expr> {
    let mut stack = vec![root];
    std::iter::from_fn(move || {
        let e = stack.pop()?;
        match e {
            Expr::And(terms, _) | Expr::Or(terms, _) => stack.extend(terms.iter().rev()),
            Expr::Array(items, _) => stack.extend(items.iter().rev()),
            Expr::FnCall(call, _) => stack.extend(call.args.iter().rev()),
            _ => {}
        }
        Some(e)
    })
}

/// The escaped names of the variables in `root`, in order.
pub fn variables(root: &Expr) -> impl Iterator<Item = &str> {
    walk(root).filter_map(|e| match e {
        Expr::Variable(v, _, _) => Some(v.1.as_str()),
        _ => None,
    })
}

/// The terms of `e`'s top-level `&&`s; `e` itself if it is not one.
pub fn conjuncts(e: &Expr) -> impl Iterator<Item = &Expr> {
    let mut stack = vec![e];
    std::iter::from_fn(move || {
        loop {
            match stack.pop()? {
                Expr::And(terms, _) => stack.extend(terms.iter().rev()),
                e => return Some(e),
            }
        }
    })
}

/// `left == right` written with the `==` operator.
pub fn equality(e: &Expr) -> Option<(&Expr, &Expr)> {
    match e {
        Expr::FnCall(call, _)
            if call.op_token.is_some() && call.name == "==" && call.args.len() == 2 =>
        {
            Some((&call.args[0], &call.args[1]))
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
    TypeMismatch { want: SqlType, found: SqlType },
    #[error("cannot compare {0:?} with {1:?} in matcher")]
    IncomparableTypes(SqlType, SqlType),
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum SqlType {
    Bool,
    Text,
    Int,
}

/// A deparsed SQL expression and its type.
struct Sql {
    sql: String,
    sql_type: SqlType,
}

impl Sql {
    fn new(sql: String, sql_type: SqlType) -> Sql {
        Sql { sql, sql_type }
    }

    fn into_bool(self) -> Result<String, Error> {
        self.into_type(SqlType::Bool)
    }

    fn into_text(self) -> Result<String, Error> {
        self.into_type(SqlType::Text)
    }

    fn into_type(self, want: SqlType) -> Result<String, Error> {
        if self.sql_type != want {
            return Err(Error::TypeMismatch {
                want,
                found: self.sql_type,
            });
        }
        Ok(self.sql)
    }
}

/// Matcher syntax that deparses to SQL over one rule row `p`, with request fields bound to $1..$n.
trait Deparse {
    fn deparse(&self, bound: &Bound) -> Result<Sql, Error>;
}

/// Integers a `FieldSet` keeps its fields in, one bit each.
pub trait Bits:
    Copy
    + Default
    + Eq
    + Ord
    + Hash
    + fmt::Debug
    + BitAnd<Output = Self>
    + BitOr<Output = Self>
    + Not<Output = Self>
{
    const BITS: u32;
    const MAX: Self;
    /// Bit `i` alone, or no bits if `i` is out of range.
    fn bit(i: usize) -> Self;
}

macro_rules! impl_bits {
    ($($t:ty),*) => {$(
        impl Bits for $t {
            const BITS: u32 = <$t>::BITS;
            const MAX: Self = <$t>::MAX;
            fn bit(i: usize) -> Self {
                u32::try_from(i).ok().and_then(|i| (1 as $t).checked_shl(i)).unwrap_or(0)
            }
        }
    )*};
}

impl_bits!(u8, u64);

/// Fields by position, of the first `T::BITS`; others are never in it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FieldSet<T = u64>(T);

impl<T: Bits> FieldSet<T> {
    pub const ALL: Self = Self(T::MAX);

    pub fn iter(self) -> impl Iterator<Item = usize> {
        (0..T::BITS as usize).filter(move |&i| self.contains(i))
    }

    /// The set without field `i`.
    pub fn remove(self, i: usize) -> Self {
        Self(self.0 & !T::bit(i))
    }

    pub fn contains(self, i: usize) -> bool {
        self.0 & T::bit(i) != T::default()
    }
}

impl<T: Bits> FromIterator<usize> for FieldSet<T> {
    fn from_iter<I: IntoIterator<Item = usize>>(fields: I) -> Self {
        Self(
            fields
                .into_iter()
                .map(T::bit)
                .fold(T::default(), |bits, bit| bits | bit),
        )
    }
}

/// The most alternatives a matcher's candidates are listed from (see `Bound::arms`).
const MAX_ARMS: usize = 16;

/// What `Model::compile_candidates_query` lists.
#[derive(Clone)]
pub struct CandidateQueries {
    /// `select v from ...`: the candidates, a superset of the values allowed unless
    /// `open_condition`.
    pub list_query: String,
    /// A condition that holds when values not in `list_query` may be allowed.
    pub open_condition: Option<String>,
    /// Whether `list_query` lists the values allowed and no others.
    pub exact: bool,
}

/// An alternative under which a matcher may hold, as conditions on a rule row `p`.
#[derive(Clone, Default)]
struct Arm {
    /// The value it allows the listed field, if it names one; otherwise any.
    value: Option<Value>,
    terms: Vec<String>,
    /// Whether it may hold where the matcher does not.
    loose: bool,
}

/// A value of the listed field: `sql` over `p` and the closure rows `from_clause` adds, which
/// `where_clause` selects.
#[derive(Clone)]
struct Value {
    sql: String,
    from_clause: String,
    where_clause: Option<String>,
}

impl Arm {
    /// Both `self` and `other`: the value of either, as the other only narrows it.
    fn and(&self, other: &Arm) -> Arm {
        Arm {
            value: self.value.clone().or_else(|| other.value.clone()),
            terms: self.terms.iter().chain(&other.terms).cloned().collect(),
            loose: self.loose || other.loose || (self.value.is_some() && other.value.is_some()),
        }
    }
}

/// A model with the r and p definitions whose fields a matcher reads.
pub(crate) struct Bound<'model> {
    pub model: &'model Model,
    pub r: Option<Key<'r'>>,
    pub p: Option<Key<'p'>>,
}

impl Bound<'_> {
    /// Resolves `e` to the request field, rule field or literal it names, if any.
    pub(crate) fn resolve<'expr>(&self, e: &'expr Expr) -> Option<Operand<'expr>> {
        match e {
            Expr::StringConstant(s, _) => Some(Operand::Literal(s.as_str())),
            Expr::Variable(v, _, _) => match self.model.token(v.1.as_str())? {
                Token::R(r, j) if Some(r) == self.r => Some(Operand::R(j.into())),
                Token::P(p, j) if Some(p) == self.p => Some(Operand::P(j.into())),
                _ => None,
            },
            _ => None,
        }
    }

    /// Recognizes a group of `||` conditions that can be transformed to `= any(...)`. For example,
    /// `p.x == a || p.x == b || c == p.x` can be transformed to `p.x = any(array[a, b, c])` when
    /// every alternative compares the same rule field with a request field or string literal.
    /// Returns the rule field and the values.
    pub(crate) fn any_of<'expr>(
        &self,
        alternatives: &'expr [Expr],
    ) -> Option<(Operand<'expr>, impl Iterator<Item = Operand<'expr>>)> {
        let pairs = alternatives
            .iter()
            .map(|alternative| {
                let (l, r) = equality(alternative)?;
                match (self.resolve(l)?, self.resolve(r)?) {
                    (p @ Operand::P(_), v @ (Operand::R(_) | Operand::Literal(_)))
                    | (v @ (Operand::R(_) | Operand::Literal(_)), p @ Operand::P(_)) => {
                        Some((p, v))
                    }
                    _ => None,
                }
            })
            .collect::<Option<Vec<_>>>()?;
        let column = pairs.iter().map(|&(p, _)| p).all_equal_value().ok()?;
        Some((column, pairs.into_iter().map(|(_, v)| v)))
    }

    /// A role call `g(a, b)` or `g(a, b, dom)` comparing request field `R(i)` with rule field
    /// `P(j)`, in either order: the call, its role definition, `i` and `j`.
    pub(crate) fn role_join<'expr>(
        &self,
        e: &'expr Expr,
    ) -> Option<(&'expr FnCallExpr, Key<'g'>, usize, usize)> {
        let Expr::FnCall(call, _) = e else {
            return None;
        };
        let g = call.name.parse().ok()?;
        let arity = self.model.role(g)?.fields().len();
        if call.op_token.is_some() || call.args.len() != arity {
            return None;
        }
        match (self.resolve(&call.args[0])?, self.resolve(&call.args[1])?) {
            (Operand::R(i), Operand::P(j)) | (Operand::P(j), Operand::R(i)) => {
                Some((call, g, i, j))
            }
            _ => None,
        }
    }

    /// The closure rows of role call `call` of role definition `g` (see `Model::closure_rows`),
    /// without the condition on argument `omit` (0 for the member, 1 for the role), if given.
    pub(crate) fn closure_rows(
        &self,
        call: &FnCallExpr,
        g: Key<'g'>,
        alias: &str,
        omit: Option<usize>,
    ) -> Result<ClosureRows, Error> {
        let arg = |i: usize| {
            (omit != Some(i) && i < call.args.len())
                .then(|| call.args[i].deparse(self).and_then(Sql::into_text))
                .transpose()
        };
        let (member, role, dom) = (arg(0)?, arg(1)?, arg(2)?);
        Ok(self
            .model
            .closure_rows(g, alias, member.as_deref(), role.as_deref(), dom.as_deref()))
    }

    /// The alternatives under which `e` may hold for a rule row `p`, as conditions on it: each
    /// names the values of request field `field` it allows, or allows any. Terms reading the field
    /// in other ways are taken as true, so the alternatives may allow more than `e`. None if there
    /// are more than MAX_ARMS of them.
    fn arms(&self, e: &Expr, field: usize) -> Result<Option<Vec<Arm>>, Error> {
        if !self.reads(e, field) {
            return Ok(Some(vec![Arm {
                terms: vec![e.deparse(self)?.into_bool()?],
                ..Arm::default()
            }]));
        }
        // Each step gives up (None) once there are too many, skipping the remaining terms.
        let step =
            |acc: Option<Vec<Arm>>, x: &Expr, combine: fn(Vec<Arm>, Vec<Arm>) -> Vec<Arm>| {
                let Some(acc) = acc else {
                    return Ok(None);
                };
                let arms = self.arms(x, field)?.map(|next| combine(acc, next));
                Ok::<_, Error>(arms.filter(|arms| arms.len() <= MAX_ARMS))
            };
        let arms = match e {
            Expr::And(terms, _) => {
                terms
                    .iter()
                    .try_fold(Some(vec![Arm::default()]), |acc, x| {
                        step(acc, x, |acc, next| {
                            acc.iter()
                                .cartesian_product(&next)
                                .map(|(a, b)| a.and(b))
                                .collect()
                        })
                    })?
            }
            Expr::Or(terms, _) => terms.iter().try_fold(Some(vec![]), |acc, x| {
                step(acc, x, |acc, next| acc.into_iter().chain(next).collect())
            })?,
            _ => Some(self.leaf_arms(e, field)?),
        };
        Ok(arms.filter(|arms| arms.len() <= MAX_ARMS))
    }

    /// `arms` of a term reading request field `field` that is no `&&` or `||`.
    fn leaf_arms(&self, e: &Expr, field: usize) -> Result<Vec<Arm>, Error> {
        let listed = |sql: String, from_clause: String, where_clause: Option<String>| Arm {
            value: Some(Value {
                sql,
                from_clause,
                where_clause,
            }),
            ..Arm::default()
        };
        if let Some((call, g, i, j)) = self.role_join(e)
            && i == field
        {
            // Its other arguments must not read the field, which is NULL here.
            let arg = usize::from(self.resolve(&call.args[0]) != Some(Operand::R(field)));
            if !call
                .args
                .iter()
                .enumerate()
                .any(|(k, a)| k != arg && self.reads(a, field))
            {
                let rows = self.closure_rows(call, g, "c", Some(arg))?;
                let value = if arg == 0 { rows.member } else { rows.role };
                let from_clause = format!(", {from}", from = rows.from);
                let mut arms = vec![listed(value, from_clause, Some(rows.conditions))];
                // The closure holds reflexive rows for the rule fields of top-level calls only.
                if !self
                    .p
                    .is_some_and(|p| self.model.reflexive_columns(g).contains(&(p, j)))
                {
                    arms.push(listed(format!("p.v{j}"), String::new(), None));
                }
                return Ok(arms);
            }
        } else if let Some((left, right)) = equality(e)
            && let (Some(Operand::R(i)), Some(o @ Operand::P(_)))
            | (Some(o @ Operand::P(_)), Some(Operand::R(i))) =
                (self.resolve(left), self.resolve(right))
            && i == field
        {
            return Ok(vec![listed(o.deparse(self)?.sql, String::new(), None)]);
        } else if let Expr::FnCall(call, _) = e
            && call.name == "keyMatch"
            && call.op_token.is_none()
            && let [key, pattern] = &call.args[..]
            && self.resolve(key) == Some(Operand::R(field))
            && let Some(o @ Operand::P(_)) = self.resolve(pattern)
        {
            // A pattern without `*` names its key; one with may match any.
            let pattern_sql = o.deparse(self)?.sql;
            let (exact, wildcard) = (
                format!("strpos({pattern_sql}, '*') = 0"),
                format!("strpos({pattern_sql}, '*') > 0"),
            );
            return Ok(vec![
                listed(pattern_sql, String::new(), Some(exact)),
                Arm {
                    terms: vec![wildcard],
                    ..Arm::default()
                },
            ]);
        }
        Ok(vec![Arm {
            loose: true,
            ..Arm::default()
        }])
    }

    /// Whether `e` reads request field `R(i)`.
    fn reads(&self, e: &Expr, i: usize) -> bool {
        walk(e).any(|x| self.resolve(x) == Some(Operand::R(i)))
    }
}

impl Deparse for Operand<'_> {
    fn deparse(&self, _: &Bound) -> Result<Sql, Error> {
        let sql = match self {
            Operand::R(i) => format!("${param}", param = i + 1),
            Operand::P(i) => format!("p.v{i}"),
            Operand::Literal(s) => s.quote_literal(),
        };
        Ok(Sql::new(sql, SqlType::Text))
    }
}

impl Deparse for Expr {
    fn deparse(&self, bound: &Bound) -> Result<Sql, Error> {
        match self {
            Expr::Or(terms, _) if let Some((column, values)) = bound.any_of(terms) => {
                let values = values
                    .map(|v| v.deparse(bound).and_then(Sql::into_text))
                    .collect::<Result<Vec<_>, _>>()?;
                let column = column.deparse(bound)?.into_text()?;
                Ok(Sql::new(
                    format!(
                        "({column} = any(array[{values}]::text[]))",
                        values = values.join(", ")
                    ),
                    SqlType::Bool,
                ))
            }
            Expr::And(terms, _) | Expr::Or(terms, _) => {
                let op = if matches!(self, Expr::And(..)) {
                    " and "
                } else {
                    " or "
                };
                let parts = terms
                    .iter()
                    .map(|x| x.deparse(bound).and_then(Sql::into_bool))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Sql::new(
                    format!("({parts})", parts = parts.join(op)),
                    SqlType::Bool,
                ))
            }
            Expr::BoolConstant(b, _) => Ok(Sql::new(b.to_string(), SqlType::Bool)),
            Expr::IntegerConstant(i, _) => Ok(Sql::new(i.to_string(), SqlType::Int)),
            Expr::StringConstant(s, _) => Ok(Sql::new(s.quote_literal(), SqlType::Text)),
            Expr::Variable(v, _, _) => match bound.resolve(self) {
                Some(o) => o.deparse(bound),
                None => Err(Error::UnknownIdentifier(v.1.to_unescaped())),
            },
            Expr::FnCall(call, _) => call.deparse(bound),
            Expr::Dot(..) => Err(Error::AttributeAccess),
            other => Err(Error::UnsupportedExpression(format!("{other:?}"))),
        }
    }
}

impl Deparse for FnCallExpr {
    fn deparse(&self, bound: &Bound) -> Result<Sql, Error> {
        let (name, args) = (self.name.as_str(), &self.args[..]);
        let text_arg = |i: usize| args[i].deparse(bound).and_then(Sql::into_text);

        // unary, binary ops
        if self.op_token.is_some() {
            return match (name, args.len()) {
                ("!", 1) => Ok(Sql::new(
                    format!("(not {arg})", arg = args[0].deparse(bound)?.into_bool()?),
                    SqlType::Bool,
                )),
                (op, 2) if let Some(&(sql_op, ordered)) = COMPARISONS.get(op) => {
                    let (left, right) = (args[0].deparse(bound)?, args[1].deparse(bound)?);
                    if left.sql_type != right.sql_type {
                        return Err(Error::IncomparableTypes(left.sql_type, right.sql_type));
                    }
                    let collate = if left.sql_type == SqlType::Text && ordered {
                        " collate \"C\""
                    } else {
                        ""
                    };
                    Ok(Sql::new(
                        format!(
                            "({left}{collate} {sql_op} {right})",
                            left = left.sql,
                            right = right.sql
                        ),
                        SqlType::Bool,
                    ))
                }
                _ => Err(Error::UnsupportedOperator(name.to_owned())),
            };
        }

        // g(member, role) through the role closure
        if let Ok(g) = name.parse()
            && let Some(arity) = bound
                .model
                .role(g)
                .map(|definition| definition.fields().len())
        {
            if args.len() != arity {
                return Err(Error::RoleArity {
                    role: name.to_owned(),
                    arity,
                    got: args.len(),
                });
            }
            let (member, role) = (text_arg(0)?, text_arg(1)?);
            let rule_bound =
                |a: &Expr| !matches!(bound.resolve(a), Some(Operand::R(_) | Operand::Literal(_)));
            // With the request side fixed, the rule column takes one of a few values: as an array,
            // they probe the rule indexes, where an IN join could scan every rule of the other fields.
            let sql = match (rule_bound(&args[0]), rule_bound(&args[1])) {
                (false, true) => {
                    let rows = bound.closure_rows(self, g, "c", Some(1))?;
                    format!(
                        "({role} = any (array(select {member} union all select {roles} from {from} where {conditions})))",
                        roles = rows.role,
                        from = rows.from,
                        conditions = rows.conditions
                    )
                }
                (true, false) => {
                    let rows = bound.closure_rows(self, g, "c", Some(0))?;
                    format!(
                        "({member} = any (array(select {role} union all select {members} from {from} where {conditions})))",
                        members = rows.member,
                        from = rows.from,
                        conditions = rows.conditions
                    )
                }
                _ => {
                    let rows = bound.closure_rows(self, g, "c", None)?;
                    format!(
                        "({member} = {role} or exists (select 1 from {from} where {conditions}))",
                        from = rows.from,
                        conditions = rows.conditions
                    )
                }
            };
            return Ok(Sql::new(sql, SqlType::Bool));
        }

        // Other built-in functions
        match (name, args.len()) {
            // rhai parses `x in [a, b, ...]` as `contains([a, b, ...], x)`
            ("contains", 2) => match &args[0] {
                Expr::Array(items, _) => {
                    let x = text_arg(1)?;
                    let items = items
                        .iter()
                        .map(|i| i.deparse(bound).and_then(Sql::into_text))
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(Sql::new(
                        format!(
                            "({x} = any(array[{items}]::text[]))",
                            items = items.join(", ")
                        ),
                        SqlType::Bool,
                    ))
                }
                _ => Err(Error::InWithoutArray),
            },
            // `keyMatch(key, pattern)`: a `*` in pattern matches the rest of key
            ("keyMatch", 2) => {
                let (key, pattern) = (text_arg(0)?, text_arg(1)?);
                Ok(Sql::new(
                    format!(
                        "({key} = {pattern} or (strpos({pattern}, '*') > 0 and starts_with({key}, left({pattern}, strpos({pattern}, '*') - 1))))"
                    ),
                    SqlType::Bool,
                ))
            }
            (builtin, 2) if let Some(function) = BUILTINS.get(builtin) => Ok(Sql::new(
                format!(
                    "{EXTSCHEMA}.{function}({key}, {pattern})",
                    key = text_arg(0)?,
                    pattern = text_arg(1)?
                ),
                SqlType::Bool,
            )),
            _ => Err(Error::UnsupportedFunction(name.to_owned())),
        }
    }
}

/// Comparison operators: their SQL, and whether they order, which compares text by byte as Go
/// does.
static COMPARISONS: phf::Map<&str, (&str, bool)> = phf::phf_map! {
    "==" => ("=", false),
    "!=" => ("<>", false),
    "<" => ("<", true),
    "<=" => ("<=", true),
    ">" => (">", true),
    ">=" => (">=", true),
};

/// Built-ins without a native SQL form, which call casbin-rs through their SQL function (see
/// `builtins!`).
static BUILTINS: phf::Map<&str, &str> = phf::phf_map! {
    "keyMatch2" => "key_match2",
    "keyMatch3" => "key_match3",
    "keyMatch4" => "key_match4",
    "keyMatch5" => "key_match5",
    "regexMatch" => "regex_match",
    "globMatch" => "glob_match",
    "ipMatch" => "ip_match",
};

/// Defines a SQL function per Casbin built-in, evaluated by casbin-rs's function of the same
/// name. Matchers translate keyMatch to SQL instead, so it can use indexes. Stable rather than
/// immutable: the planner would otherwise evaluate them on the empty rule of a check, whose ''
/// fields some reject, though that rule is only read when there are no rules.
macro_rules! builtins {
    ($($function:ident),* $(,)?) => {$(
        #[doc = concat!("casbin-rs's `", stringify!($function), "(key, pattern)`.")]
        #[pg_extern(stable, parallel_safe)]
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
    fn to_unescaped(&self) -> String;
}

impl Unescape for str {
    fn to_unescaped(&self) -> String {
        let mut out = String::with_capacity(self.len());
        let mut after_identifier = false;
        let mut chars = self.chars().peekable();
        while let Some(c) = chars.next() {
            out.push(c);
            if !after_identifier && (c == 'r' || c == 'p') {
                while let Some(d) = chars.next_if(char::is_ascii_digit) {
                    out.push(d);
                }
                if chars.next_if_eq(&'_').is_some() {
                    out.push('.');
                }
            }
            after_identifier = c.is_ascii_alphanumeric() || c == '_';
        }
        out
    }
}

impl Model {
    /// Decides a request (fields $1..$n, none NULL) with the prepared check of `enforce_context`.
    fn enforce(&self, enforce_context: Context, request: &[&str]) -> Result<bool, crate::Error> {
        Spi::connect(|client| {
            let statement = self.prepared_check(enforce_context, || {
                let types = vec![PgOid::BuiltIn(PgBuiltInOids::TEXTOID); request.len()];
                // Request fields are parameters, the same for the whole statement.
                let sql = self.check(enforce_context, FieldSet::default());
                Ok::<_, pgrx::spi::SpiError>(std::rc::Rc::new(
                    client.prepare(&*sql, &types)?.keep(),
                ))
            })?;
            let args: Vec<DatumWithOid> = request.iter().map(|&v| v.into()).collect();
            let allowed = client
                .select(&*statement, Some(1), &args)?
                .first()
                .get_one::<bool>()?;
            Ok(allowed.unwrap_or(false))
        })
    }

    /// The rules of policy definition `rules` as FROM item `p`(id, v0, v1, ...), its fields by
    /// position. Without rules, casbin-go evaluates the matcher once against an empty rule, as it
    /// does when there are no rules: a single all-empty allow rule.
    fn rules_from_item(&self, rules: Option<Key<'p'>>) -> String {
        let Some(rules) = rules else {
            return "(select null::bigint) p(id)".into();
        };
        let policy = &self.policies[rules];
        let empty = policy
            .iter()
            .map(|f| match f {
                Field::Eft => "'allow'",
                _ => "''",
            })
            .join(", ");
        let columns = self
            .field_columns(rules)
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{c} as v{i}"))
            .join(", ");
        let p = self.rule_table(rules);
        format!(
            "(select id, {columns} from {p} union all select null, {empty} where not exists (select 1 from {p})) p"
        )
    }

    /// The values of request field `field` that matcher `m` with `effect` may allow over the rules
    /// of policy definition `rules`, given the other request fields as $1..$n: a superset of those
    /// `compile_check_query` allows unless `open_condition` holds. None if the rules cannot name
    /// them.
    pub(crate) fn compile_candidates_query(
        &self,
        m: &Matcher,
        effect: Effect,
        rules: Option<Key<'p'>>,
        field: usize,
    ) -> Result<Option<CandidateQueries>, Error> {
        let Some(p) = rules.filter(|_| effect != Effect::DenyOverride) else {
            return Ok(None);
        };
        let bound = Bound {
            model: self,
            r: m.r,
            p: m.p,
        };
        let Some(arms) = bound.arms(&*parse(&m.expr)?, field)? else {
            return Ok(None);
        };
        let (listed, open): (Vec<Arm>, Vec<Arm>) =
            arms.into_iter().partition(|a| a.value.is_some());
        if listed.is_empty() || open.iter().any(|a| a.terms.is_empty()) {
            return Ok(None);
        }
        let allow_condition = self.policies[p]
            .iter()
            .position(|f| matches!(f, Field::Eft))
            .map_or_else(String::new, |eft| format!("p.v{eft} = 'allow' and "));
        let from = self.rules_from_item(rules);
        fn where_clause<'a>(mut terms: impl Iterator<Item = &'a String>) -> String {
            let conditions = terms.join(" and ");
            if conditions.is_empty() {
                "true".into()
            } else {
                conditions
            }
        }
        // The list is read when it is short, or up to a limit to learn whether it is: closure
        // rows are looked up per rule, which OFFSET 0 keeps the planner to, rather than joined.
        let list_query = listed
            .iter()
            .map(|a| {
                let v = a.value.as_ref().expect("a listed arm");
                match v.from_clause.strip_prefix(", ") {
                    Some(closure_rows) => format!(
                        "select listed.v from {from} cross join lateral (select {value} as v \
                         from {closure_rows} where {closure_conditions} offset 0) listed \
                         where {allow_condition}{conditions}",
                        value = v.sql,
                        closure_conditions = where_clause(v.where_clause.iter()),
                        conditions = where_clause(a.terms.iter())
                    ),
                    None => format!(
                        "select {value} from {from} where {allow_condition}{conditions}",
                        value = v.sql,
                        conditions = where_clause(v.where_clause.iter().chain(&a.terms))
                    ),
                }
            })
            .join(" union all ");
        let open_condition = (!open.is_empty()).then(|| {
            format!(
                "exists (select 1 from {from} where {allow_condition}({arms}))",
                arms = open
                    .iter()
                    .map(|a| format!("({conditions})", conditions = where_clause(a.terms.iter())))
                    .join(" or ")
            )
        });
        let exact = effect == Effect::Allow && open.is_empty() && !listed.iter().any(|a| a.loose);
        Ok(Some(CandidateQueries {
            list_query,
            open_condition,
            exact,
        }))
    }

    /// `select <decision>` of matcher `m` and `effect` for request fields $1..$n, over the rules of
    /// policy definition `rules` (see `Matcher::rules`): what pgcasbin.enforce() runs, and what
    /// the planner hook inlines in its place, for the request fields in `varying` varying per row
    /// of the enclosing query.
    pub(crate) fn compile_check_query(
        &self,
        m: &Matcher,
        effect: Effect,
        rules: Option<Key<'p'>>,
        varying: FieldSet,
    ) -> Result<String, Error> {
        let bound = Bound {
            model: self,
            r: m.r,
            p: m.p,
        };
        // A top-level role call on a varying request field joins its closure, reflexive rows
        // included, so that the planner can unnest the check into a join with the rules.
        let root = parse(&m.expr)?;
        let mut aliases = (1..).map(|n| format!("c{n}"));
        let (joins, terms): (Vec<_>, Vec<_>) = conjuncts(&root)
            .map(|term| match bound.role_join(term) {
                Some((call, g, i, _)) if varying.contains(i) => {
                    let alias = aliases.next().expect("endless aliases");
                    let rows = bound.closure_rows(call, g, &alias, None)?;
                    Ok::<_, Error>((Some(format!(", {from}", from = rows.from)), rows.conditions))
                }
                _ => Ok((None, term.deparse(&bound)?.into_bool()?)),
            })
            .process_results(|terms| terms.unzip())?;
        let joins = joins.into_iter().flatten().join("");
        let matcher_where_clause = format!("({terms})", terms = terms.join(" and "));
        let policy = rules.map_or(&[][..], |p| &self.policies[p][..]);
        let from_clause = format!("{rules}{joins}", rules = self.rules_from_item(rules));
        // TODO: let create_model map `priority` and `dom` to other fields, like casbin-go's
        // SetFieldIndex; they are found by name only.
        let column = |field: Field| {
            policy
                .iter()
                .position(|f| *f == field)
                .map(|i| format!("p.v{i}"))
        };
        let exists_matching = |eft_value: &str| match column(Field::Eft) {
            Some(eft_column) => format!(
                "exists (select 1 from {from_clause} where {eft_column} = {eft_value} and {matcher_where_clause})",
                eft_value = eft_value.quote_literal()
            ),
            None => format!("exists (select 1 from {from_clause} where {matcher_where_clause})"),
        };
        let decision = match (effect, column(Field::Eft)) {
            (Effect::DenyOverride, Some(_)) => {
                format!("not {denied}", denied = exists_matching("deny"))
            }
            (Effect::DenyOverride, None) => "true".into(),
            (Effect::AllowAndNotDeny, Some(_)) => {
                format!(
                    "{allowed} and not {denied}",
                    allowed = exists_matching("allow"),
                    denied = exists_matching("deny")
                )
            }
            (Effect::Priority | Effect::SubjectPriority, Some(eft)) => {
                let subject_priority = effect == Effect::SubjectPriority;
                let from_clause = if subject_priority {
                    format!(
                        "{rules} left join {subject_levels} l on {level_dom} = {policy_dom} \
                         and l.name = p.v0{joins}",
                        rules = self.rules_from_item(rules),
                        subject_levels = self.subject_level_table(),
                        level_dom = self.dom_column(Key::default(), "l"),
                        policy_dom = column(Field::Dom).unwrap_or_else(|| "''".into()),
                    )
                } else {
                    from_clause
                };
                let order = column(Field::Priority)
                    .map(|priority| format!("nullif({priority}, '')::int nulls last"))
                    .into_iter()
                    .chain(subject_priority.then(|| "coalesce(l.level, 0) desc".into()))
                    .chain(["p.id".into()])
                    .join(", ");
                format!(
                    "coalesce((select {eft} = 'allow' from {from_clause} where {eft} in ('allow', 'deny') \
                     and {matcher_where_clause} order by {order} limit 1), false)"
                )
            }
            _ => exists_matching("allow"),
        };
        Ok(format!("select {decision}"))
    }
}
