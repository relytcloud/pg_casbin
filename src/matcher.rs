//! pgcasbin.enforce: casbin-rs's matcher syntax tree (a rhai expression) translated into SQL over
//! one rule row `p`, combined over the p rules by the policy effect.

use crate::EXTSCHEMA;
use crate::model::{Context, Effect, Field, Key, Matcher, Model, Token};
use crate::pg::Quote;
use itertools::Itertools;
use pgrx::datum::DatumWithOid;
use pgrx::prelude::*;
use pgrx::{FromDatum, Internal, JsonB, PgList};
use rhai::{Engine, Expr, FnCallExpr, Stmt};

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
    let vals: Vec<&str> = values.iter().map(String::as_str).collect();
    crate::pg::privileged(|| {
        let c = Model::new_from_cached(model)?
            .ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
        let ctx = c.context(context, [r, p, e, m])?;
        let expected = c.requests[ctx.r].len();
        (vals.len() == expected).ok_or_else(|| crate::Error::RequestFields {
            model: model.to_owned(),
            expected,
            got: vals.len(),
        })?;
        c.enforce(ctx, &vals)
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
/// for one of a few values. With `valid_for` other than 'text', only those valid as that type.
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
    let known = crate::candidates::request_from_json(&request);
    let values = crate::pg::privileged(|| {
        let c = Model::new_from_cached(model)?
            .ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
        let names: Vec<&str> = context.iter().map(String::as_str).collect();
        let [context, r, p, e, m] = names[..] else {
            panic!("context lists context, r, p, e and m");
        };
        let ctx = c.context(context, [r, p, e, m])?;
        let field = usize::try_from(field).expect("a field index");
        let sql = crate::candidates::listed_sql(&c, ctx, field, &known)
            .expect("enforce lists only fields it can list")
            .list;
        let sql = if valid_for == "text" {
            sql
        } else {
            format!(
                "SELECT v FROM ({sql}) candidates(v) WHERE pg_catalog.pg_input_is_valid(v, {type_name})",
                type_name = valid_for.quoted()
            )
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
                .select(&sql, None, &args)?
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

/// Sets the rows of a SupportRequestRows for a pgcasbin._candidates call to its constant
/// `estimate` argument; returns the request if it did.
unsafe fn set_candidate_rows(node: *mut pg_sys::Node) -> Option<*mut pg_sys::Node> {
    if (*node).type_ != pg_sys::NodeTag::T_SupportRequestRows {
        return None;
    }
    let req = node.cast::<pg_sys::SupportRequestRows>();
    let call = (*req).node;
    if (*call).type_ != pg_sys::NodeTag::T_FuncExpr {
        return None;
    }
    let args = PgList::<pg_sys::Node>::from_pg((*call.cast::<pg_sys::FuncExpr>()).args);
    let estimate = args
        .get_ptr(5)
        .filter(|a| (**a).type_ == pg_sys::NodeTag::T_Const)?
        .cast::<pg_sys::Const>();
    (*req).rows = i64::from_datum((*estimate).constvalue, (*estimate).constisnull)? as f64;
    Some(node)
}

/// A leaf of a matcher that names one value: the bound request field `R(i)` (`r.obj` with
/// `r = sub, obj, act` is `R(1)`, SQL parameter `$2`), the rule field `P(i)` (`p.obj` is `P(1)`,
/// column `p.v1`), or a string literal.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Operand<'e> {
    R(usize),
    P(usize),
    Lit(&'e str),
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

/// The terms of `e`'s top-level `&&`s; `e` itself if it is not one.
pub fn conjuncts(e: &Expr) -> Vec<&Expr> {
    match e {
        Expr::And(xs, _) => xs.iter().flat_map(conjuncts).collect(),
        _ => vec![e],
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
    fn deparse(&self, m: &Bound) -> Result<Sql, Error>;
}

/// The most alternatives a matcher's candidates are listed from (see `Bound::arms`).
const MAX_ARMS: usize = 16;

/// What `Model::compile_candidates_query` lists.
#[derive(Clone)]
pub struct CandidateQueries {
    /// `select v from ...`: the candidates, a superset of the values allowed unless `open`.
    pub list: String,
    /// A condition that holds when values not in `list` may be allowed.
    pub open: Option<String>,
}

/// An alternative under which a matcher may hold, as conditions on a rule row `p`.
#[derive(Clone, Default)]
struct Arm {
    /// The value it allows the listed field, if it names one; otherwise any.
    value: Option<Value>,
    terms: Vec<String>,
}

/// A value of the listed field: `sql` over `p` and the closure rows `join` adds, which `term`
/// selects.
#[derive(Clone)]
struct Value {
    sql: String,
    join: String,
    term: Option<String>,
}

impl Arm {
    /// Both `self` and `other`: the value of either, as the other only narrows it.
    fn and(&self, other: &Arm) -> Arm {
        Arm {
            value: self.value.clone().or_else(|| other.value.clone()),
            terms: self.terms.iter().chain(&other.terms).cloned().collect(),
        }
    }
}

/// Closure rows of a role call, as `Bound::closure_rows` gives them.
pub(crate) struct ClosureRows {
    /// FROM items, comma-separated.
    pub from: String,
    pub conds: String,
    /// The columns of the member and of the role.
    pub member: String,
    pub role: String,
}

/// A model with the r and p definitions whose fields a matcher reads.
pub(crate) struct Bound<'a> {
    pub model: &'a Model,
    pub r: Option<Key<'r'>>,
    pub p: Option<Key<'p'>>,
}

impl Bound<'_> {
    /// Resolves `e` to the request field, rule field or literal it names, if any.
    pub(crate) fn resolve<'e>(&self, e: &'e Expr) -> Option<Operand<'e>> {
        match e {
            Expr::StringConstant(s, _) => Some(Operand::Lit(s.as_str())),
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
    pub(crate) fn any_of<'e>(
        &self,
        alternatives: &'e [Expr],
    ) -> Option<(Operand<'e>, Vec<Operand<'e>>)> {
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

    /// A role call `g(a, b)` or `g(a, b, dom)` comparing request field `R(i)` with rule field
    /// `P(j)`, in either order: the call, its role definition, `i` and `j`.
    pub(crate) fn role_join<'e>(
        &self,
        e: &'e Expr,
    ) -> Option<(&'e FnCallExpr, Key<'g'>, usize, usize)> {
        let Expr::FnCall(f, _) = e else {
            return None;
        };
        let g = f.name.parse().ok()?;
        let arity = self.model.role(g)?.fields().len();
        if f.op_token.is_some() || f.args.len() != arity {
            return None;
        }
        match (self.resolve(&f.args[0])?, self.resolve(&f.args[1])?) {
            (Operand::R(i), Operand::P(j)) | (Operand::P(j), Operand::R(i)) => Some((f, g, i, j)),
            _ => None,
        }
    }

    /// The closure rows of role call `f` of role definition `g` (see `closure_row_filter`): FROM
    /// items, their conditions, and the columns of the member and the role. A leafy role
    /// definition's closure holds rows of roles only, which its members reach through their
    /// anchors `{alias}_a` (see `Model::anchor_source`), one link deeper.
    pub(crate) fn closure_rows(
        &self,
        f: &FnCallExpr,
        g: Key<'g'>,
        alias: &str,
        omit: Option<usize>,
    ) -> Result<ClosureRows, Error> {
        if self.model.is_deep(g) {
            return self.path_rows(f, g, alias, omit);
        }
        let closure_table = self.model.closure_table(g);
        if !self.model.is_leafy(g) {
            return Ok(ClosureRows {
                from: format!("{closure_table} {alias}"),
                conds: self.closure_row_filter(f, g, alias, omit)?,
                member: format!("{alias}.member"),
                role: format!("{alias}.role"),
            });
        }
        let anchor = format!("{alias}_a");
        let mut conds = vec![
            format!("{alias}.member = {anchor}.anchor"),
            format!(
                "({anchor}.member = {anchor}.anchor or {alias}.depth < {max})",
                max = self.model.max_hierarchy_level
            ),
        ];
        if omit != Some(0) {
            let member = f.args[0].deparse(self)?.into_text()?;
            conds.push(format!("{anchor}.member = {member}"));
        }
        if omit != Some(1) {
            let role = f.args[1].deparse(self)?.into_text()?;
            conds.push(format!("{alias}.role = {role}"));
        }
        if f.args.len() == 3 {
            let d = f.args[2].deparse(self)?.into_text()?;
            let doms = match self.model.wildcard(g) {
                Some(w) => format!("in ({d}, {})", w.quoted()),
                None => format!("= {d}"),
            };
            conds.push(format!(
                "({anchor}.member = {anchor}.anchor or {anchor}.dom {doms})"
            ));
            conds.push(format!("({alias}.depth = 0 or {alias}.dom {doms})"));
        }
        Ok(ClosureRows {
            from: format!(
                "{anchors} {anchor}, {closure_table} {alias}",
                anchors = self.model.anchor_source(g)
            ),
            conds: format!("({})", conds.join(" and ")),
            member: format!("{anchor}.member"),
            role: format!("{alias}.role"),
        })
    }

    /// `closure_rows` of deep tree `g`, from the paths `alias` (see [`crate::paths`]): a role of a
    /// member is in its path, or with leafy, in the path of an anchor `{alias}_a` of it, within the
    /// hierarchy limit. A value is its own role in every domain, as the closure's depth-0 rows.
    fn path_rows(
        &self,
        f: &FnCallExpr,
        g: Key<'g'>,
        alias: &str,
        omit: Option<usize>,
    ) -> Result<ClosureRows, Error> {
        let paths = self.model.path_table(g);
        let member = (omit != Some(0))
            .then(|| f.args[0].deparse(self).and_then(Sql::into_text))
            .transpose()?;
        let role = (omit != Some(1))
            .then(|| f.args[1].deparse(self).and_then(Sql::into_text))
            .transpose()?;
        let dom = (f.args.len() == 3)
            .then(|| f.args[2].deparse(self).and_then(Sql::into_text))
            .transpose()?;
        let leafy = self.model.is_leafy(g);
        let anchor = format!("{alias}_a");
        let mut conds = vec![];
        if leafy {
            conds.push(format!("{alias}.member = {anchor}.anchor"));
        }
        if let Some(m) = &member {
            let holder = if leafy { &anchor } else { alias };
            conds.push(format!("{holder}.member = {m}"));
        }
        if let Some(r) = &role {
            conds.push(format!("{alias}.path @> array[{r}]"));
            if leafy {
                conds.push(format!(
                    "({anchor}.member = {anchor}.anchor or array_position({alias}.path, {r}) <= {max})",
                    max = self.model.max_hierarchy_level
                ));
            }
        }
        if let Some(d) = &dom {
            if leafy {
                conds.push(format!(
                    "({anchor}.member = {anchor}.anchor or {anchor}.dom = {d})"
                ));
            }
            conds.push(match &role {
                Some(r) => format!("({alias}.dom in ({d}, '') or {alias}.member = {r})"),
                None => format!("{alias}.dom in ({d}, '')"),
            });
        }
        let path = if leafy {
            format!(
                "case when {anchor}.member = {anchor}.anchor then {alias}.path else {alias}.path[1:{max}] end",
                max = self.model.max_hierarchy_level
            )
        } else {
            format!("{alias}.path")
        };
        Ok(ClosureRows {
            from: if leafy {
                format!(
                    "{anchors} {anchor}, {paths} {alias}",
                    anchors = self.model.anchor_source(g)
                )
            } else {
                format!("{paths} {alias}")
            },
            conds: if conds.is_empty() {
                "true".to_owned()
            } else {
                format!("({})", conds.join(" and "))
            },
            member: if leafy {
                format!("{anchor}.member")
            } else {
                format!("{alias}.member")
            },
            role: format!("unnest({path})"),
        })
    }

    /// Role call `f` as conditions on the closure rows `alias` of its role definition `g`, whose
    /// reflexive rows (depth 0) hold in every domain; without the condition on argument `omit`
    /// (0 for the member, 1 for the role), if given.
    fn closure_row_filter(
        &self,
        f: &FnCallExpr,
        g: Key<'g'>,
        alias: &str,
        omit: Option<usize>,
    ) -> Result<String, Error> {
        let mut conds = vec![];
        for (i, column) in ["member", "role"].into_iter().enumerate() {
            if omit != Some(i) {
                let arg = f.args[i].deparse(self)?.into_text()?;
                conds.push(format!("{alias}.{column} = {arg}"));
            }
        }
        // Role definitions without a domain have closures without one.
        if f.args.len() == 3 {
            let d = f.args[2].deparse(self)?.into_text()?;
            conds.push(match self.model.wildcard(g) {
                Some(w) => format!(
                    "({alias}.depth = 0 or {alias}.dom in ({d}, {wildcard}))",
                    wildcard = w.quoted()
                ),
                None => format!("({alias}.depth = 0 or {alias}.dom = {d})"),
            });
        }
        Ok(format!("({})", conds.join(" and ")))
    }

    /// The alternatives under which `e` may hold for a rule row `p`, as conditions on it: each
    /// names the values of request field `field` it allows, or allows any. Terms reading the field
    /// in other ways are taken as true, so the alternatives may allow more than `e`. None if there
    /// are more than MAX_ARMS of them.
    fn arms(&self, e: &Expr, field: usize) -> Result<Option<Vec<Arm>>, Error> {
        if !self.reads(e, field) {
            return Ok(Some(vec![Arm {
                value: None,
                terms: vec![e.deparse(self)?.into_bool()?],
            }]));
        }
        let arms = match e {
            Expr::And(xs, _) => {
                let mut acc = vec![Arm::default()];
                for x in xs.iter() {
                    let Some(next) = self.arms(x, field)? else {
                        return Ok(None);
                    };
                    acc = acc
                        .iter()
                        .flat_map(|a| next.iter().map(move |b| a.and(b)))
                        .collect();
                    if acc.len() > MAX_ARMS {
                        return Ok(None);
                    }
                }
                acc
            }
            Expr::Or(xs, _) => {
                let mut acc = vec![];
                for x in xs.iter() {
                    let Some(next) = self.arms(x, field)? else {
                        return Ok(None);
                    };
                    acc.extend(next);
                }
                acc
            }
            _ => self.leaf_arms(e, field)?,
        };
        Ok((arms.len() <= MAX_ARMS).then_some(arms))
    }

    /// `arms` of a term reading request field `field` that is no `&&` or `||`.
    fn leaf_arms(&self, e: &Expr, field: usize) -> Result<Vec<Arm>, Error> {
        let listed = |sql: String, join: String, term: Option<String>| Arm {
            value: Some(Value { sql, join, term }),
            terms: vec![],
        };
        if let Some((f, g, i, j)) = self.role_join(e)
            && i == field
        {
            // Its other arguments must not read the field, which is NULL here.
            let arg = usize::from(self.resolve(&f.args[0]) != Some(Operand::R(field)));
            if !f
                .args
                .iter()
                .enumerate()
                .any(|(k, a)| k != arg && self.reads(a, field))
            {
                let rows = self.closure_rows(f, g, "c", Some(arg))?;
                let value = if arg == 0 { rows.member } else { rows.role };
                let mut arms = vec![listed(value, format!(", {}", rows.from), Some(rows.conds))];
                // The closure holds reflexive rows for the rule fields of top-level calls only.
                if !self
                    .p
                    .is_some_and(|p| self.model.reflexive_columns(g).contains(&(p, j)))
                {
                    arms.push(listed(format!("p.v{j}"), String::new(), None));
                }
                return Ok(arms);
            }
        } else if let Some((l, r)) = equality(e)
            && let (Some(Operand::R(i)), Some(o @ Operand::P(_)))
            | (Some(o @ Operand::P(_)), Some(Operand::R(i))) = (self.resolve(l), self.resolve(r))
            && i == field
        {
            return Ok(vec![listed(o.deparse(self)?.sql, String::new(), None)]);
        } else if let Expr::FnCall(f, _) = e
            && f.name == "keyMatch"
            && f.op_token.is_none()
            && let [key, pattern] = &f.args[..]
            && self.resolve(key) == Some(Operand::R(field))
            && let Some(o @ Operand::P(_)) = self.resolve(pattern)
        {
            // A pattern without `*` names its key; one with may match any.
            let p = o.deparse(self)?.sql;
            return Ok(vec![
                listed(
                    p.clone(),
                    String::new(),
                    Some(format!("strpos({p}, '*') = 0")),
                ),
                Arm {
                    value: None,
                    terms: vec![format!("strpos({p}, '*') > 0")],
                },
            ]);
        }
        Ok(vec![Arm::default()])
    }

    /// Whether `e` reads request field `R(i)`.
    fn reads(&self, e: &Expr, i: usize) -> bool {
        let mut found = false;
        walk(e, &mut |x| found |= self.resolve(x) == Some(Operand::R(i)));
        found
    }
}

impl Deparse for Operand<'_> {
    fn deparse(&self, _: &Bound) -> Result<Sql, Error> {
        let sql = match self {
            Operand::R(i) => format!("${}", i + 1),
            Operand::P(i) => format!("p.v{i}"),
            Operand::Lit(s) => s.quoted(),
        };
        Ok(Sql::new(sql, Ty::Text))
    }
}

impl Deparse for Expr {
    fn deparse(&self, m: &Bound) -> Result<Sql, Error> {
        match self {
            Expr::Or(xs, _) if let Some((col, values)) = m.any_of(xs) => {
                let values = values
                    .iter()
                    .map(|v| v.deparse(m).and_then(Sql::into_text))
                    .collect::<Result<Vec<_>, _>>()?;
                let col = col.deparse(m)?.into_text()?;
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
                    .map(|x| x.deparse(m).and_then(Sql::into_bool))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Sql::new(format!("({})", parts.join(op)), Ty::Bool))
            }
            Expr::BoolConstant(b, _) => Ok(Sql::new(b.to_string(), Ty::Bool)),
            Expr::IntegerConstant(i, _) => Ok(Sql::new(i.to_string(), Ty::Int)),
            Expr::StringConstant(s, _) => Ok(Sql::new(s.quoted(), Ty::Text)),
            Expr::Variable(v, _, _) => match m.resolve(self) {
                Some(o) => o.deparse(m),
                None => Err(Error::UnknownIdentifier(v.1.unescaped())),
            },
            Expr::FnCall(f, _) => f.deparse(m),
            Expr::Dot(..) => Err(Error::AttributeAccess),
            other => Err(Error::UnsupportedExpression(format!("{other:?}"))),
        }
    }
}

impl Deparse for FnCallExpr {
    fn deparse(&self, m: &Bound) -> Result<Sql, Error> {
        let (name, args) = (self.name.as_str(), &self.args[..]);
        let text_arg = |i: usize| args[i].deparse(m).and_then(Sql::into_text);

        // unary, binary ops
        if self.op_token.is_some() {
            return match (name, args.len()) {
                ("!", 1) => Ok(Sql::new(
                    format!("(not {})", args[0].deparse(m)?.into_bool()?),
                    Ty::Bool,
                )),
                ("==" | "!=" | "<" | "<=" | ">" | ">=", 2) => {
                    let (l, r) = (args[0].deparse(m)?, args[1].deparse(m)?);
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
        if let Ok(g) = name.parse()
            && let Some(arity) = m.model.role(g).map(|r| r.fields().len())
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
                |a: &Expr| !matches!(m.resolve(a), Some(Operand::R(_) | Operand::Lit(_)));
            // With the request side fixed, the rule column takes one of a few values: as an array,
            // they probe the rule indexes, where an IN join could scan every rule of the other fields.
            let sql = match (rule_bound(&args[0]), rule_bound(&args[1])) {
                (false, true) => {
                    let c = m.closure_rows(self, g, "c", Some(1))?;
                    format!(
                        "({role} = any (array(select {member} union all select {} from {} where {})))",
                        c.role, c.from, c.conds
                    )
                }
                (true, false) => {
                    let c = m.closure_rows(self, g, "c", Some(0))?;
                    format!(
                        "({member} = any (array(select {role} union all select {} from {} where {})))",
                        c.member, c.from, c.conds
                    )
                }
                _ => {
                    let c = m.closure_rows(self, g, "c", None)?;
                    format!(
                        "({member} = {role} or exists (select 1 from {} where {}))",
                        c.from, c.conds
                    )
                }
            };
            return Ok(Sql::new(sql, Ty::Bool));
        }

        // Other built-in functions
        match (name, args.len()) {
            // rhai parses `x in [a, b, ...]` as `contains([a, b, ...], x)`
            ("contains", 2) => match &args[0] {
                Expr::Array(items, _) => {
                    let x = text_arg(1)?;
                    let items = items
                        .iter()
                        .map(|i| i.deparse(m).and_then(Sql::into_text))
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
                let (k, p) = (text_arg(0)?, text_arg(1)?);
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
                    format!("{function}({}, {})", text_arg(0)?, text_arg(1)?),
                    Ty::Bool,
                ))
            }
            _ => Err(Error::UnsupportedFunction(name.to_owned())),
        }
    }
}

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

impl Model {
    /// Decides a request (fields $1..$n, none NULL) with the prepared check of `ctx`.
    fn enforce(&self, ctx: Context, request: &[&str]) -> Result<bool, crate::Error> {
        Spi::connect(|client| {
            let prepared = self.prepared_checks.borrow().get(&ctx).cloned();
            let statement = if let Some(s) = prepared {
                s
            } else {
                let types = vec![PgOid::BuiltIn(PgBuiltInOids::TEXTOID); request.len()];
                // Request fields are parameters, the same for the whole statement.
                let sql = self.check(ctx, 0);
                let s = std::rc::Rc::new(client.prepare(&*sql, &types)?.keep());
                self.prepared_checks.borrow_mut().insert(ctx, s.clone());
                s
            };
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
    /// of policy definition `rules`, given the other request fields as $1..$n: `list` selects a
    /// superset of the values `compile_check_query` allows, possibly with duplicates, unless
    /// `open` holds. `open`, given when some alternative of the matcher allows a value no rule
    /// names, holds when a rule matches such an alternative. None if the values cannot be listed:
    /// when no alternative names them, one always may allow any value, or the effect allows
    /// requests that no rule matches.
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
        let Some(arms) = bound.arms(&parse(&m.expr)?, field)? else {
            return Ok(None);
        };
        let (mut listed, mut open): (Vec<Arm>, Vec<Arm>) =
            arms.into_iter().partition(|a| a.value.is_some());
        if listed.is_empty() || open.iter().any(|a| a.terms.is_empty()) {
            return Ok(None);
        }
        if let Some(eft) = self.policies[p]
            .iter()
            .position(|f| matches!(f, Field::Eft))
        {
            for arm in listed.iter_mut().chain(&mut open) {
                arm.terms.push(format!("p.v{eft} = 'allow'"));
            }
        }
        let from = self.rules_from_item(rules);
        let conds = |terms: &[String]| {
            if terms.is_empty() {
                "true".to_owned()
            } else {
                terms.join(" and ")
            }
        };
        let list = listed
            .iter()
            .map(|a| {
                let v = a.value.as_ref().expect("a listed arm");
                let terms: Vec<String> = v
                    .term
                    .iter()
                    .cloned()
                    .chain(a.terms.iter().cloned())
                    .collect();
                format!(
                    "select {} from {from}{} where {}",
                    v.sql,
                    v.join,
                    conds(&terms)
                )
            })
            .join(" union all ");
        let open = (!open.is_empty()).then(|| {
            format!(
                "exists (select 1 from {from} where {})",
                open.iter()
                    .map(|a| format!("({})", conds(&a.terms)))
                    .join(" or ")
            )
        });
        Ok(Some(CandidateQueries { list, open }))
    }

    /// `select <decision>` of matcher `m` and `effect` for request fields $1..$n, over the rules of
    /// policy definition `rules` (see `Matcher::rules`): what pgcasbin.enforce() runs, and what
    /// the planner hook inlines in its place. Bit i of `varying_rindex_bitmap` marks request field
    /// i as varying per row of the enclosing query; fields from 8 on are compiled as fixed.
    pub(crate) fn compile_check_query(
        &self,
        m: &Matcher,
        effect: Effect,
        rules: Option<Key<'p'>>,
        varying_rindex_bitmap: u8,
    ) -> Result<String, Error> {
        let bound = Bound {
            model: self,
            r: m.r,
            p: m.p,
        };
        // A top-level role call on a varying request field joins its closure, reflexive rows
        // included, so that the planner can unnest the check into a join with the rules.
        let root = parse(&m.expr)?;
        let mut joins = vec![];
        let terms = conjuncts(&root)
            .into_iter()
            .map(|term| match bound.role_join(term) {
                Some((f, g, i, _))
                    if varying_rindex_bitmap.checked_shr(i as u32).unwrap_or(0) & 1 == 1 =>
                {
                    let alias = format!("c{}", joins.len() + 1);
                    let rows = bound.closure_rows(f, g, &alias, None)?;
                    joins.push(format!(", {}", rows.from));
                    Ok(rows.conds)
                }
                _ => term.deparse(&bound)?.into_bool(),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let matched = format!("({})", terms.join(" and "));
        let no_fields = vec![];
        let policy = rules.map_or(&no_fields, |p| &self.policies[p]);
        let rows = format!("{}{}", self.rules_from_item(rules), joins.concat());
        // TODO: let create_model map `priority` and `dom` to other fields, like casbin-go's
        // SetFieldIndex; they are found by name only.
        let column = |field: Field| {
            policy
                .iter()
                .position(|f| *f == field)
                .map(|i| format!("p.v{i}"))
        };
        let exists_matching = |eft_value: &str| match column(Field::Eft) {
            Some(e) => format!(
                "exists (select 1 from {rows} where {e} = {eft_value} and {matched})",
                eft_value = eft_value.quoted()
            ),
            None => format!("exists (select 1 from {rows} where {matched})"),
        };
        let decision = match (effect, column(Field::Eft)) {
            (Effect::DenyOverride, Some(_)) => format!("not {}", exists_matching("deny")),
            (Effect::DenyOverride, None) => "true".into(),
            (Effect::AllowAndNotDeny, Some(_)) => {
                format!(
                    "{allowed} and not {denied}",
                    allowed = exists_matching("allow"),
                    denied = exists_matching("deny")
                )
            }
            (Effect::Priority | Effect::SubjectPriority, Some(eft)) => {
                let mut keys = vec![];
                if let Some(pr) = column(Field::Priority) {
                    keys.push(format!("nullif({pr}, '')::int nulls last"));
                }
                if effect == Effect::SubjectPriority {
                    let policy_dom = column(Field::Dom).unwrap_or_else(|| "''".into());
                    keys.push(format!(
                        "coalesce((select l.level from {subject_levels} l \
                         where {level_dom} = {policy_dom} and l.name = p.v0), 0) desc",
                        subject_levels = self.subject_level_table(),
                        level_dom = self.dom_column(Key::default(), "l")
                    ));
                }
                keys.push("p.id".into());
                format!(
                    "coalesce((select {eft} = 'allow' from {rows} where {eft} in ('allow', 'deny') \
                     and {matched} order by {order} limit 1), false)",
                    order = keys.join(", ")
                )
            }
            _ => exists_matching("allow"),
        };
        Ok(format!("select {decision}"))
    }
}
