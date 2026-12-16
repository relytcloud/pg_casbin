//! Inlining a pgcasbin.enforce() call, as Postgres inlines a SQL function: the decision of its
//! model and context as quals over the request fields, which the planner can join with the rest of
//! the query.

use super::candidates::{Candidates, Key, PlanTime};
use crate::EXTSCHEMA;
use crate::Error;
use crate::model::{Context, Model};
use crate::pg::{Quote, UnwrapOrPgError, any_node, is_node, text_const};
use itertools::Itertools;
use pgrx::pg_sys::{self, NodeTag, Oid};
use pgrx::prelude::*;
use pgrx::{FromDatum, IntoDatum, PgBox, PgList};
use std::ffi::{CString, c_int, c_void};
use std::ptr::null_mut;
use std::rc::Rc;

/// The arguments of pgcasbin.enforce(), by position.
#[derive(Clone, Copy)]
enum EnforceArg {
    Request = 0,
    Model = 1,
    Context = 2,
    M = 6,
}

/// Why a pgcasbin.enforce() call is left to run as a function call.
#[derive(Debug, thiserror::Error)]
enum NotInlined {
    #[error("the model argument is not a text constant")]
    ModelNotConstant,
    #[error("the context arguments are not text constants")]
    ContextNotConstant,
    #[error("model \"{0}\" does not exist")]
    ModelNotFound(String),
    #[error("{0}")]
    Context(Error),
    #[error("model \"{model}\" expects {expected} request fields, got {got}")]
    RequestFields {
        model: String,
        expected: usize,
        got: usize,
    },
    #[error("the request calls a volatile function")]
    VolatileRequest,
}

/// A call's arguments in declaration order, named arguments placed and defaults filled in.
unsafe fn positional_args(call: *mut pg_sys::FuncExpr) -> PgList<pg_sys::Node> {
    let tuple = pg_sys::SearchSysCache1(
        pg_sys::SysCacheIdentifier::PROCOID as c_int,
        pg_sys::Datum::from((*call).funcid),
    );
    assert!(
        !tuple.is_null(),
        "cache lookup failed for function {:?}",
        (*call).funcid
    );
    let args = pg_sys::expand_function_arguments(
        pg_sys::list_copy((*call).args),
        false,
        (*call).funcresulttype,
        tuple,
    );
    pg_sys::ReleaseSysCache(tuple);
    PgList::from_pg(args)
}

/// An inlinable pgcasbin.enforce() call: its model and context, an expression per request field,
/// and for a request that is neither ARRAY[...] nor a constant array, a guard sending arrays of
/// another shape (or NULL) to the function itself.
struct Inlinable {
    model: Rc<Model>,
    enforce_context: Context,
    fields: Vec<*mut pg_sys::Node>,
    guard: Option<*mut pg_sys::Node>,
}

unsafe fn inlinable(call: *mut pg_sys::FuncExpr) -> Result<Inlinable, NotInlined> {
    let args = positional_args(call);
    let name = args
        .get_ptr(EnforceArg::Model as usize)
        .and_then(|node| text_const(node))
        .ok_or(NotInlined::ModelNotConstant)?;
    let model = Model::cached(&name)
        .unwrap_or_pg_error()
        .ok_or_else(|| NotInlined::ModelNotFound(name.clone()))?;
    let context: Vec<String> = (EnforceArg::Context as usize..=EnforceArg::M as usize)
        .map(|i| args.get_ptr(i).and_then(|node| text_const(node)))
        .collect::<Option<_>>()
        .ok_or(NotInlined::ContextNotConstant)?;
    let (context, r, p, e, m) = context
        .iter()
        .map(String::as_str)
        .collect_tuple()
        .expect("context, r, p, e and m");
    let enforce_context = model
        .context(context, [r, p, e, m])
        .map_err(NotInlined::Context)?;
    let arity = model.requests[enforce_context.r].len();
    let request = args
        .get_ptr(EnforceArg::Request as usize)
        .expect("enforce takes a request");
    let (fields, guard) = request_fields(request, arity, || {
        [model.name.as_str(), context, r, p, e, m]
            .map(Quote::quote_literal)
            .join(", ")
    })?;
    if fields.len() != arity {
        return Err(NotInlined::RequestFields {
            model: name,
            expected: arity,
            got: fields.len(),
        });
    }
    if fields
        .iter()
        .any(|field| pg_sys::contain_volatile_functions(*field))
    {
        return Err(NotInlined::VolatileRequest);
    }
    Ok(Inlinable {
        model,
        enforce_context,
        fields,
        guard,
    })
}

/// An expression per field of `request`, a text[] expression of a model with `arity` request
/// fields, and its guard (see `Inlinable`), which calls pgcasbin.enforce() with the request and
/// `enforce_args`, the other arguments as literals.
unsafe fn request_fields(
    request: *mut pg_sys::Node,
    arity: usize,
    enforce_args: impl FnOnce() -> String,
) -> Result<(Vec<*mut pg_sys::Node>, Option<*mut pg_sys::Node>), NotInlined> {
    if is_node(request, NodeTag::T_ArrayExpr) && !(*request.cast::<pg_sys::ArrayExpr>()).multidims {
        let elements =
            PgList::<pg_sys::Node>::from_pg((*request.cast::<pg_sys::ArrayExpr>()).elements);
        return Ok((elements.iter_ptr().collect(), None));
    }
    if is_node(request, NodeTag::T_Const) && !(*request.cast::<pg_sys::Const>()).constisnull {
        let values =
            Vec::<Option<String>>::from_datum((*request.cast::<pg_sys::Const>()).constvalue, false)
                .expect("a text[] constant");
        let fields = values
            .iter()
            .map(|v| make_text_const(v.as_deref()))
            .collect();
        return Ok((fields, None));
    }
    // ARRAY[..] of another type cast to text[], as `current_user` makes it one of name: each
    // element, cast.
    if is_node(request, NodeTag::T_ArrayCoerceExpr) {
        let coerce = request.cast::<pg_sys::ArrayCoerceExpr>();
        let array = (*coerce).arg.cast::<pg_sys::ArrayExpr>();
        if is_node(array.cast(), NodeTag::T_ArrayExpr) && !(*array).multidims {
            let fields = PgList::<pg_sys::Node>::from_pg((*array).elements)
                .iter_ptr()
                .map(|element| {
                    let cast = replace_case_test((*coerce).elemexpr.cast(), element.cast());
                    pg_sys::eval_const_expressions(null_mut(), cast)
                })
                .collect();
            return Ok((fields, None));
        }
    }
    // Any other text[] expression E: its n elements, from whatever lower bound. The guard passes
    // other shapes and NULL to pgcasbin.enforce(E) itself, which raises their error or returns
    // false; cheaper conditions may already deny such a request first.
    if pg_sys::contain_volatile_functions(request) {
        return Err(NotInlined::VolatileRequest);
    }
    let fields = (0..arity)
        .map(|k| format!("$1[pg_catalog.array_lower($1, 1) OPERATOR(pg_catalog.+) {k}]"))
        .join(", ");
    let sql = format!(
        "SELECT {fields}, CASE
            WHEN pg_catalog.array_ndims($1) OPERATOR(pg_catalog.=) 1
            AND pg_catalog.cardinality($1) OPERATOR(pg_catalog.=) {arity}
            THEN true
            ELSE {EXTSCHEMA}.enforce($1, {enforce_args})
        END",
        enforce_args = enforce_args()
    );
    let request = [request];
    let mut substitution = Substitution::new(&request);
    let substitution_context = (&raw mut substitution).cast();
    let mut exprs: Vec<*mut pg_sys::Node> = parse_select(&sql, &[pg_sys::TEXTARRAYOID])
        .into_iter()
        .map(|expr| substitute(expr, substitution_context))
        .collect();
    let guard = exprs.pop();
    Ok((exprs, guard))
}

/// `node`, the cast of an array's element, with `context`, a `Node`, as that element.
#[pg_guard]
unsafe extern "C-unwind" fn replace_case_test(
    node: *mut pg_sys::Node,
    context: *mut c_void,
) -> *mut pg_sys::Node {
    if is_node(node, NodeTag::T_CaseTestExpr) {
        return pg_sys::copyObjectImpl(context).cast();
    }
    pg_sys::expression_tree_mutator_impl(node, Some(replace_case_test), context)
}

/// An inlined pgcasbin.enforce() call: what it returns, as quals over the request fields that the
/// planner can join with the rest of the query.
pub(super) struct Check {
    /// Without these the call is false whatever the rules: no request field is NULL, and the
    /// request has the shape the model expects.
    pub(super) quals: Vec<*mut pg_sys::Node>,
    /// The decision of the context's rules.
    decision: *mut pg_sys::Node,
    pub(super) candidates: Option<Candidates>,
}

impl Check {
    /// Its NULL tests of columns.
    pub(super) unsafe fn null_tests(&self) -> impl Iterator<Item = *mut pg_sys::Node> {
        self.quals
            .iter()
            .copied()
            .filter(|&qual| is_node(qual, NodeTag::T_NullTest) && pg_sys::contain_var_clause(qual))
    }

    /// The expression to replace the call by. Candidates counted while planning come before the
    /// decision, or stand for it if they are exact.
    pub(super) unsafe fn to_expr(&self) -> *mut pg_sys::Node {
        let (candidates_qual, decided) = match self.candidates {
            Some(Candidates {
                qual,
                gating_qual: None,
                exact,
            }) => (Some(qual), exact),
            _ => (None, false),
        };
        make_and(
            self.quals
                .iter()
                .copied()
                .chain(candidates_qual)
                .chain((!decided).then_some(self.decision)),
        )
    }
}

/// The check that pgcasbin.enforce(request, 'model', ...) inlines as. A call that cannot be
/// inlined is left to run as a function call per row, with a NOTICE saying why. `queries` are the
/// call's query and those enclosing it, innermost last; `at_run_time` allows candidates that only
/// the executor can tell to be few.
pub(super) unsafe fn check(
    call: *mut pg_sys::FuncExpr,
    queries: &[*mut pg_sys::Query],
    plan_time: &PlanTime,
    at_run_time: bool,
) -> Option<Check> {
    // A call reading no column decides once per statement, which the function does with the plan
    // it keeps; a decision planned inline would cost a statement planned each time more.
    if !reads_column(call.cast()) && !pg_sys::contain_volatile_functions(call.cast()) {
        // Without FROM the call runs once as it is, and the statement stays an expression, as
        // PL/pgSQL takes it to be.
        let query = *queries.last().expect("the call's query");
        if (*query).rtable.is_null() {
            return None;
        }
        return Some(Check {
            quals: vec![],
            decision: inline_expr("SELECT (SELECT $1)", &[pg_sys::BOOLOID], &[call.cast()]),
            candidates: None,
        });
    }
    let Inlinable {
        model,
        enforce_context,
        fields,
        guard,
    } = inlinable(call)
        .inspect_err(|reason| {
            // The fallback reports a missing model, wrong context or wrong request as an error
            // itself.
            if !matches!(
                reason,
                NotInlined::ModelNotFound(_)
                    | NotInlined::Context(_)
                    | NotInlined::RequestFields { .. }
            ) {
                notice!("{EXTSCHEMA}.enforce() is not inlined, so it runs per row: {reason}");
            }
        })
        .ok()?;
    let types = vec![pg_sys::TEXTOID; fields.len()];
    // Fields reading columns of this query level correlate the decision with it.
    let correlated = fields
        .iter()
        .positions(|&e| pg_sys::contain_var_clause(e))
        .collect();
    let decision_query = model.decision_query(enforce_context, correlated);
    let query = *queries.last().expect("the call's query");
    let decision =
        super::exceptions::decision(&model, enforce_context, &fields, query, &decision_query)
            .unwrap_or_else(|| inline_expr(&decision_query, &types, &fields));
    let candidates = Candidates::new(
        &model,
        enforce_context,
        &fields,
        queries,
        plan_time,
        at_run_time,
    );
    // enforce() is false, never NULL, when a request field is NULL: when its key or the prefix
    // before it is, which a scan can test where it cannot test their concatenation.
    let not_null = fields
        .iter()
        .flat_map(|&e| {
            let key = Key::new(e);
            key.prefix.into_iter().chain([key.expr])
        })
        .filter(|&e| !is_node(e, NodeTag::T_Const) || (*e.cast::<pg_sys::Const>()).constisnull)
        .map(|e| {
            let mut test = PgBox::<pg_sys::NullTest>::alloc_node(NodeTag::T_NullTest);
            test.arg = pg_sys::copyObjectImpl(e.cast()).cast();
            test.nulltesttype = pg_sys::NullTestType::IS_NOT_NULL;
            test.location = -1;
            test.into_pg().cast()
        });
    Some(Check {
        quals: guard.into_iter().chain(not_null).collect(),
        decision,
        candidates,
    })
}

/// Whether `expr` reads a column, of its query or an enclosing one.
pub(super) unsafe fn reads_column(expr: *mut pg_sys::Node) -> bool {
    any_node(expr, |node| {
        matches!((*node).type_, NodeTag::T_Var | NodeTag::T_Query)
    })
}

/// The expression `select_query`, a SELECT of one expression with parameters of `types`, reading
/// rule tables as their owner and with its parameters replaced by `elements`.
pub(super) unsafe fn inline_expr(
    select_query: &str,
    types: &[Oid],
    elements: &[*mut pg_sys::Node],
) -> *mut pg_sys::Node {
    let expr = parse_select(select_query, types)[0];
    check_as_owner(expr);
    let mut substitution = Substitution::new(elements);
    substitute(expr, (&raw mut substitution).cast())
}

/// Rule tables read by the inserted subqueries are checked as the extension owner, as
/// pgcasbin.enforce() itself reads them.
unsafe fn check_as_owner(expr: *mut pg_sys::Node) {
    let (_, owner) = crate::model::model_relid_and_owner();
    any_node(expr, |node| {
        if is_node(node, NodeTag::T_Query) {
            let query = node.cast::<pg_sys::Query>();
            for info in
                PgList::<pg_sys::RTEPermissionInfo>::from_pg((*query).rteperminfos).iter_ptr()
            {
                (*info).checkAsUser = owner;
            }
        }
        false
    });
}

struct Substitution<'request> {
    elements: &'request [*mut pg_sys::Node],
    depth: u32,
    /// Set when an expression with a subquery was put into the query being mutated.
    sublinks: bool,
}

impl<'request> Substitution<'request> {
    fn new(elements: &'request [*mut pg_sys::Node]) -> Self {
        Substitution {
            elements,
            depth: 0,
            sublinks: false,
        }
    }
}

/// Replaces parameters $1..$n by the request expressions, adjusting their outer references
/// for the subquery level they land in.
#[pg_guard]
unsafe extern "C-unwind" fn substitute(
    node: *mut pg_sys::Node,
    context: *mut c_void,
) -> *mut pg_sys::Node {
    let Some(n) = node.as_ref() else {
        return node;
    };
    let substitution = &mut *context.cast::<Substitution>();
    match n.type_ {
        NodeTag::T_Param
            if (*node.cast::<pg_sys::Param>()).paramkind == pg_sys::ParamKind::PARAM_EXTERN =>
        {
            let i = (*node.cast::<pg_sys::Param>()).paramid as usize - 1;
            let e = pg_sys::copyObjectImpl(substitution.elements[i].cast()).cast();
            if substitution.depth > 0 {
                pg_sys::IncrementVarSublevelsUp(e, substitution.depth as c_int, 0);
            }
            substitution.sublinks |= pg_sys::checkExprHasSubLink(e);
            e
        }
        NodeTag::T_Query => {
            let outer = std::mem::replace(&mut substitution.sublinks, false);
            substitution.depth += 1;
            let query = pg_sys::query_tree_mutator_impl(node.cast(), Some(substitute), context, 0)
                .cast::<pg_sys::Query>();
            substitution.depth -= 1;
            if substitution.sublinks {
                (*query).hasSubLinks = true;
            }
            substitution.sublinks = outer;
            query.cast()
        }
        _ => pg_sys::expression_tree_mutator_impl(node, Some(substitute), context),
    }
}

/// The target list expressions of `sql`, a SELECT with parameters of `types`.
unsafe fn parse_select(sql: &str, types: &[Oid]) -> Vec<*mut pg_sys::Node> {
    PgList::<pg_sys::TargetEntry>::from_pg((*parse_query(sql, types)).targetList)
        .iter_ptr()
        .map(|entry| (*entry).expr.cast())
        .collect()
}

/// A text constant; NULL for None.
pub(super) unsafe fn make_text_const(value: Option<&str>) -> *mut pg_sys::Node {
    let datum = value.and_then(IntoDatum::into_datum);
    pg_sys::makeConst(
        pg_sys::TEXTOID,
        -1,
        pg_sys::DEFAULT_COLLATION_OID,
        -1,
        datum.unwrap_or(pg_sys::Datum::from(0usize)),
        datum.is_none(),
        false,
    )
    .cast()
}

/// The analyzed `sql`, a single statement with parameters of `types`.
pub(super) unsafe fn parse_query(sql: &str, types: &[Oid]) -> *mut pg_sys::Query {
    let sql = pg_sys::pstrdup(CString::new(sql).expect("no NUL in SQL").as_ptr());
    let raw = PgList::<pg_sys::RawStmt>::from_pg(pg_sys::pg_parse_query(sql))
        .get_ptr(0)
        .expect("one statement");
    pg_sys::parse_analyze_fixedparams(raw, sql, types.as_ptr(), types.len() as c_int, null_mut())
}

/// The AND of `quals`, which are not empty.
pub(super) unsafe fn make_and(
    quals: impl IntoIterator<Item = *mut pg_sys::Node>,
) -> *mut pg_sys::Node {
    let quals = quals
        .into_iter()
        .fold(null_mut(), |list, qual| pg_sys::lappend(list, qual.cast()));
    pg_sys::make_ands_explicit(quals).cast()
}

/// The quals that `quals` is the AND of, not looking into `leaf`.
pub(super) unsafe fn conjuncts(
    quals: *mut pg_sys::Node,
    leaf: Option<*mut pg_sys::Node>,
) -> Vec<*mut pg_sys::Node> {
    if Some(quals) != leaf
        && is_node(quals, NodeTag::T_BoolExpr)
        && (*quals.cast::<pg_sys::BoolExpr>()).boolop == pg_sys::BoolExprType::AND_EXPR
    {
        PgList::<pg_sys::Node>::from_pg((*quals.cast::<pg_sys::BoolExpr>()).args)
            .iter_ptr()
            .flat_map(|arg| conjuncts(arg, leaf))
            .collect()
    } else {
        vec![quals]
    }
}
