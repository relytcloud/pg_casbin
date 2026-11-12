//! Planner hook to rewrite pgcasbin functions into plain SQL that the planner can optimize.
//!
//! Current rewrite passes:
//! - `pgcasbin.enforce(request, model, context, r, p, e, m)`

use crate::EXTSCHEMA;
use crate::Error;
use crate::candidates::Gate;
use crate::model::{Context, Model};
use crate::pg::{Quote, UnwrapOrPgError, is_node, text_const};
use itertools::Itertools;
use pgrx::pg_sys::{self, NodeTag, Oid};
use pgrx::prelude::*;
use pgrx::{FromDatum, IntoDatum, PgList};
use std::cell::Cell;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr::null_mut;
use std::rc::Rc;

static mut PREV_PLANNER_HOOK: pg_sys::planner_hook_type = None;

pub fn register_planner_hook() {
    unsafe {
        PREV_PLANNER_HOOK = pg_sys::planner_hook;
        pg_sys::planner_hook = Some(planner_hook);
    }
}

#[pg_guard]
unsafe extern "C-unwind" fn planner_hook(
    parse: *mut pg_sys::Query,
    query_string: *const c_char,
    cursor_options: c_int,
    bound_params: pg_sys::ParamListInfo,
) -> *mut pg_sys::PlannedStmt {
    let plan = |parse| match PREV_PLANNER_HOOK {
        Some(prev) => prev(parse, query_string, cursor_options, bound_params),
        None => pg_sys::standard_planner(parse, query_string, cursor_options, bound_params),
    };
    if !should_rewrite(parse.cast(), null_mut()) {
        return plan(parse);
    }
    crate::candidates::forget_counts();
    let rewrite = |parse, topk| {
        let rewritten = crate::candidates::with_bound_params(bound_params, || {
            rewrite_query(parse, &[], true, topk)
        });
        if rewritten && pg_sys::message_level_is_interesting(pg_sys::DEBUG1 as c_int) {
            let sql = CStr::from_ptr(pg_sys::pg_get_querydef(parse, true));
            debug1!(
                "{EXTSCHEMA} rewrote the query as:\n{}",
                sql.to_string_lossy()
            );
        }
        plan(parse)
    };
    let as_written = crate::topk::enabled()
        .then(|| pg_sys::copyObjectImpl(parse.cast()).cast::<pg_sys::Query>());
    let planned = rewrite(parse, false);
    match as_written {
        Some(as_written) if crate::topk::sorts_all_for_limit((*planned).planTree) => {
            // The rounds are worth planning for when they cost less than the query as written,
            // which the plan with them also holds.
            let topk = rewrite(as_written, true);
            let cost = |planned: *mut pg_sys::PlannedStmt| (*(*planned).planTree).total_cost;
            if cost(topk) < 2.0 * cost(planned) {
                topk
            } else {
                planned
            }
        }
        _ => planned,
    }
}

/// The oids of the functions the planner hook rewrites.
#[derive(Clone, Copy, Default)]
struct Functions {
    enforce: Oid,
}

thread_local! {
    /// InvalidOid until looked up, and again once pg_proc changes.
    static FUNCTIONS: Cell<Functions> = Cell::default();
}

unsafe extern "C-unwind" fn on_syscache(_arg: pg_sys::Datum, _cacheid: c_int, _hashvalue: u32) {
    FUNCTIONS.take();
}

/// Forgets the function oids whenever pg_proc changes, e.g. by (re)creating the extension.
pub fn register_syscache_callback() {
    unsafe {
        pg_sys::CacheRegisterSyscacheCallback(
            pg_sys::SysCacheIdentifier::PROCOID as c_int,
            Some(on_syscache),
            pg_sys::Datum::from(0),
        );
    }
}

unsafe fn functions() -> Functions {
    let functions = FUNCTIONS.get();
    if functions.enforce != pg_sys::InvalidOid {
        return functions;
    }
    let lookup = |function: &str, args: &[Oid]| {
        let name = CString::new(format!("{EXTSCHEMA}.{function}")).expect("no NUL in a name");
        let name = pg_sys::stringToQualifiedNameList(name.as_ptr(), null_mut());
        pg_sys::LookupFuncName(name, args.len() as c_int, args.as_ptr(), true)
    };
    let text = pg_sys::TEXTOID;
    let functions = Functions {
        enforce: lookup(
            "enforce",
            &[pg_sys::TEXTARRAYOID, text, text, text, text, text, text],
        ),
    };
    FUNCTIONS.set(functions);
    functions
}

/// Whether the query tree contains a call that may be rewritten.
unsafe extern "C-unwind" fn should_rewrite(node: *mut pg_sys::Node, context: *mut c_void) -> bool {
    node.as_ref().is_some_and(|n| match n.type_ {
        NodeTag::T_FuncExpr if is_enforce(node.cast()) => true,
        NodeTag::T_Query => {
            pg_sys::query_tree_walker_impl(node.cast(), Some(should_rewrite), context, 0)
        }
        _ => pg_sys::expression_tree_walker_impl(node, Some(should_rewrite), context),
    })
}

struct Rewrite {
    /// This query and those enclosing it, innermost last.
    queries: Vec<*mut pg_sys::Query>,
    /// The enforce calls that are top-level conditions of this query's WHERE.
    top_level: Vec<*mut pg_sys::Node>,
    /// Whether this query may be replaced by a union of copies of it: the statement itself, or a
    /// subquery in FROM.
    copyable: bool,
    /// The FROM subqueries of this query.
    from_subqueries: Vec<*mut pg_sys::Node>,
    /// Conditions for copies of this query to replace it by once it is rewritten, and the inlined
    /// call they are for (see `candidates::duplicate`).
    gate: Option<(Gate, *mut pg_sys::Node)>,
    /// Whether to check the best rows first where this query is a top-k (see `topk::overfetch`).
    topk: bool,
    /// The inlined top-level call, if it is the only one and lists no candidates.
    check: Option<*mut pg_sys::Node>,
    /// Set when subqueries were inserted into this query level.
    sublinks: bool,
    /// Set when a call was replaced at this level or in its subqueries.
    rewritten: bool,
}

/// Rewrites `query`, given the queries enclosing it (innermost last); whether it replaced a
/// call.
unsafe fn rewrite_query(
    query: *mut pg_sys::Query,
    outer_queries: &[*mut pg_sys::Query],
    copyable: bool,
    topk: bool,
) -> bool {
    let rtable = PgList::<pg_sys::RangeTblEntry>::from_pg((*query).rtable);
    let top_level = top_level_calls((*(*query).jointree).quals);
    let from_subqueries = rtable
        .iter_ptr()
        .filter(|&rte| (*rte).rtekind == pg_sys::RTEKind::RTE_SUBQUERY)
        .map(|rte| (*rte).subquery.cast())
        .collect();
    let mut rewrite = Rewrite {
        queries: outer_queries.iter().copied().chain([query]).collect(),
        top_level,
        copyable,
        from_subqueries,
        gate: None,
        topk,
        check: None,
        sublinks: false,
        rewritten: false,
    };
    pg_sys::query_tree_mutator_impl(
        query,
        Some(mutate),
        (&raw mut rewrite).cast(),
        pg_sys::QTW_DONT_COPY_QUERY as c_int,
    );
    let topk = rewrite
        .check
        .and_then(|check| crate::topk::overfetch(query, check, rewrite.gate.is_some()));
    match (rewrite.gate, topk) {
        (Some((gate, check)), topk) => crate::candidates::duplicate(query, gate, check, topk),
        (None, Some(topk)) => *query = *topk,
        (None, None) => {}
    }
    if rewrite.sublinks {
        (*query).hasSubLinks = true;
    }
    rewrite.rewritten
}

#[pg_guard]
unsafe extern "C-unwind" fn mutate(
    node: *mut pg_sys::Node,
    context: *mut c_void,
) -> *mut pg_sys::Node {
    let Some(n) = node.as_ref() else {
        return node;
    };
    let rewrite = &mut *context.cast::<Rewrite>();
    let new = match n.type_ {
        NodeTag::T_Query => {
            let copyable = rewrite.from_subqueries.contains(&node);
            rewrite.rewritten |=
                rewrite_query(node.cast(), &rewrite.queries, copyable, rewrite.topk);
            Some(node)
        }
        NodeTag::T_FuncExpr if is_enforce(node.cast()) => {
            let top_level =
                rewrite.copyable && rewrite.gate.is_none() && rewrite.top_level.contains(&node);
            let mut listed = false;
            let mut gate = None;
            rewrite_enforce(
                node.cast(),
                &rewrite.queries,
                top_level,
                &mut gate,
                &mut listed,
            )
            .inspect(|&check| {
                if let Some(gate) = gate {
                    rewrite.gate = Some((gate, check));
                }
                if rewrite.topk && rewrite.copyable && rewrite.top_level == [node] && !listed {
                    rewrite.check = Some(check);
                }
                rewrite.sublinks = true;
                rewrite.rewritten = true;
            })
        }
        _ => None,
    };
    new.unwrap_or_else(|| pg_sys::expression_tree_mutator_impl(node, Some(mutate), context))
}

/// The enforce calls among the top-level conditions of `quals`.
unsafe fn top_level_calls(quals: *mut pg_sys::Node) -> Vec<*mut pg_sys::Node> {
    let Some(n) = quals.as_ref() else {
        return vec![];
    };
    match n.type_ {
        NodeTag::T_FuncExpr if is_enforce(quals.cast()) => vec![quals],
        NodeTag::T_BoolExpr
            if (*quals.cast::<pg_sys::BoolExpr>()).boolop == pg_sys::BoolExprType::AND_EXPR =>
        {
            PgList::<pg_sys::Node>::from_pg((*quals.cast::<pg_sys::BoolExpr>()).args)
                .iter_ptr()
                .flat_map(|arg| top_level_calls(arg))
                .collect()
        }
        _ => vec![],
    }
}

/// The arguments of pgcasbin.enforce(), by position.
#[derive(Clone, Copy)]
enum EnforceArg {
    Request = 0,
    Model = 1,
    Context = 2,
    M = 6,
}

unsafe fn is_enforce(call: *mut pg_sys::FuncExpr) -> bool {
    (*call).funcid == functions().enforce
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
    let (fields, guard): (Vec<*mut pg_sys::Node>, _) = if is_node(request, NodeTag::T_ArrayExpr)
        && !(*request.cast::<pg_sys::ArrayExpr>()).multidims
    {
        let elements =
            PgList::<pg_sys::Node>::from_pg((*request.cast::<pg_sys::ArrayExpr>()).elements);
        (elements.iter_ptr().collect(), None)
    } else if is_node(request, NodeTag::T_Const) && !(*request.cast::<pg_sys::Const>()).constisnull
    {
        let values =
            Vec::<Option<String>>::from_datum((*request.cast::<pg_sys::Const>()).constvalue, false)
                .expect("a text[] constant");
        let fields = values
            .iter()
            .map(|v| make_text_const(v.as_deref()))
            .collect();
        (fields, None)
    } else {
        // Any other text[] expression E: its n elements, from whatever lower bound. The guard
        // passes other shapes and NULL to pgcasbin.enforce(E) itself, which raises their error or
        // returns false; cheaper conditions may already deny such a request first.
        if pg_sys::contain_volatile_functions(request) {
            return Err(NotInlined::VolatileRequest);
        }
        let fields = (0..arity)
            .map(|k| format!("$1[pg_catalog.array_lower($1, 1) OPERATOR(pg_catalog.+) {k}]"))
            .join(", ");
        let call_args = [model.name.as_str(), context, r, p, e, m]
            .map(Quote::quote_literal)
            .join(", ");
        let sql = format!(
            "SELECT {fields}, CASE
                WHEN pg_catalog.array_ndims($1) OPERATOR(pg_catalog.=) 1
                AND pg_catalog.cardinality($1) OPERATOR(pg_catalog.=) {arity}
                THEN true
                ELSE {EXTSCHEMA}.enforce($1, {call_args})
            END"
        );
        let request = [request];
        let mut substitution = Substitution::new(&request);
        let substitution_context = (&raw mut substitution).cast();
        let mut exprs: Vec<*mut pg_sys::Node> = parse_select(&sql, &[pg_sys::TEXTARRAYOID])
            .into_iter()
            .map(|expr| substitute(expr, substitution_context))
            .collect();
        let guard = exprs.pop();
        (exprs, guard)
    };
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

/// Replaces pgcasbin.enforce(request, 'model', ...) by the context's decision expression, so the planner
/// can join it with the rest of the query. A call that cannot be inlined is left as is and runs as
/// a function call per row, with a NOTICE saying why. `queries` are the call's query and those
/// enclosing it, innermost last.
unsafe fn rewrite_enforce(
    call: *mut pg_sys::FuncExpr,
    queries: &[*mut pg_sys::Query],
    top_level: bool,
    gate: &mut Option<Gate>,
    listed: &mut bool,
) -> Option<*mut pg_sys::Node> {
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
    // Fields reading columns of this query level vary per row.
    let varying = fields
        .iter()
        .positions(|&e| pg_sys::contain_var_clause(e))
        .collect();
    let expr = inline_expr(&model.check(enforce_context, varying), &types, &fields);
    let (candidates, exact) =
        match crate::candidates::filter(&model, enforce_context, &fields, queries, top_level) {
            Some(crate::candidates::Listing::Filter { condition, exact }) => {
                *listed = true;
                (Some(condition), exact)
            }
            Some(crate::candidates::Listing::Gate(listing)) => {
                *gate = Some(listing);
                (None, false)
            }
            None => (None, false),
        };
    // enforce() is false, never NULL, when a request field is NULL.
    let not_null = fields
        .iter()
        .filter(|&&e| !is_node(e, NodeTag::T_Const) || (*e.cast::<pg_sys::Const>()).constisnull)
        .map(|&e| {
            let test = pg_sys::palloc0(size_of::<pg_sys::NullTest>()).cast::<pg_sys::NullTest>();
            (*test).xpr.type_ = NodeTag::T_NullTest;
            (*test).arg = pg_sys::copyObjectImpl(e.cast()).cast();
            (*test).nulltesttype = pg_sys::NullTestType::IS_NOT_NULL;
            (*test).location = -1;
            test.cast()
        });
    Some(make_and(
        guard
            .into_iter()
            .chain(not_null)
            .chain(candidates)
            .chain((!exact).then_some(expr)),
    ))
}

/// The expression `select_query`, a SELECT of one expression with parameters of `types`, reading
/// rule tables as their owner and with its parameters replaced by `elements`.
pub(crate) unsafe fn inline_expr(
    select_query: &str,
    types: &[Oid],
    elements: &[*mut pg_sys::Node],
) -> *mut pg_sys::Node {
    let expr = parse_select(select_query, types)[0];
    let (_, mut owner) = crate::model::model_relid_and_owner();
    check_as_owner(expr, (&raw mut owner).cast());
    let mut substitution = Substitution::new(elements);
    substitute(expr, (&raw mut substitution).cast())
}

/// Rule tables read by the inserted subqueries are checked as the extension owner, as
/// pgcasbin.enforce() itself reads them.
pub(crate) unsafe extern "C-unwind" fn check_as_owner(
    node: *mut pg_sys::Node,
    owner: *mut c_void,
) -> bool {
    node.as_ref().is_some_and(|n| match n.type_ {
        NodeTag::T_Query => {
            let query = node.cast::<pg_sys::Query>();
            for info in
                PgList::<pg_sys::RTEPermissionInfo>::from_pg((*query).rteperminfos).iter_ptr()
            {
                (*info).checkAsUser = *owner.cast::<Oid>();
            }
            pg_sys::query_tree_walker_impl(query, Some(check_as_owner), owner, 0)
        }
        _ => pg_sys::expression_tree_walker_impl(node, Some(check_as_owner), owner),
    })
}

pub(crate) struct Substitution<'request> {
    elements: &'request [*mut pg_sys::Node],
    depth: u32,
    /// Set when an expression with a subquery was put into the query being mutated.
    sublinks: bool,
}

impl<'request> Substitution<'request> {
    pub fn new(elements: &'request [*mut pg_sys::Node]) -> Self {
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
pub(crate) unsafe extern "C-unwind" fn substitute(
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

/// The analyzed `sql`, a single statement with parameters of `types`.
pub(crate) unsafe fn parse_query(sql: &str, types: &[Oid]) -> *mut pg_sys::Query {
    let sql = pg_sys::pstrdup(CString::new(sql).expect("no NUL in SQL").as_ptr());
    let raw = PgList::<pg_sys::RawStmt>::from_pg(pg_sys::pg_parse_query(sql))
        .get_ptr(0)
        .expect("one statement");
    pg_sys::parse_analyze_fixedparams(raw, sql, types.as_ptr(), types.len() as c_int, null_mut())
}

/// The target list expressions of `sql`, a SELECT with parameters of `types`.
pub(crate) unsafe fn parse_select(sql: &str, types: &[Oid]) -> Vec<*mut pg_sys::Node> {
    PgList::<pg_sys::TargetEntry>::from_pg((*parse_query(sql, types)).targetList)
        .iter_ptr()
        .map(|entry| (*entry).expr.cast())
        .collect()
}

/// A text constant; NULL for None.
unsafe fn make_text_const(value: Option<&str>) -> *mut pg_sys::Node {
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

/// The conjunction of `conditions`, which is not empty.
pub(crate) unsafe fn make_and(
    conditions: impl IntoIterator<Item = *mut pg_sys::Node>,
) -> *mut pg_sys::Node {
    let mut conditions = conditions.into_iter();
    let first = conditions.next().expect("a condition");
    let Some(second) = conditions.next() else {
        return first;
    };
    let list = [first, second]
        .into_iter()
        .chain(conditions)
        .fold(null_mut(), |list, condition| {
            pg_sys::lappend(list, condition.cast())
        });
    pg_sys::makeBoolExpr(pg_sys::BoolExprType::AND_EXPR, list, -1).cast()
}
