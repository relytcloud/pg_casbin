//! The walk over a query tree that replaces each `pgcasbin.enforce()` call.

use super::inline::Check;
use super::{alternatives, inline};
use crate::EXTSCHEMA;
use pgrx::PgList;
use pgrx::pg_sys::{self, NodeTag, Oid};
use pgrx::prelude::*;
use std::cell::Cell;
use std::ffi::{CString, c_int, c_void};
use std::ptr::null_mut;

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
pub(super) fn register_syscache_callback() {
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
pub(super) unsafe extern "C-unwind" fn should_rewrite(
    node: *mut pg_sys::Node,
    context: *mut c_void,
) -> bool {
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
    /// The enforce calls that are top-level conditions of this query's WHERE, if it may be
    /// replaced by alternatives: a plain SELECT that is the statement itself or a subquery in
    /// FROM.
    top_level: Vec<*mut pg_sys::Node>,
    /// The FROM subqueries of this query.
    from_subqueries: Vec<*mut pg_sys::Node>,
    /// Whether the alternatives of a top-k include its rounds.
    rounds: bool,
    /// The top-level check that this query's alternatives are for, and what it was inlined as.
    alternated: Option<(*mut pg_sys::Node, Check)>,
    /// Set when subqueries were inserted into this query level.
    sublinks: bool,
    /// Set when a call was replaced at this level or in its subqueries.
    rewritten: bool,
}

/// Rewrites `query`, given the queries enclosing it (innermost last): each call becomes its
/// check (see `inline::check`), and a query that only knows how best to run when it does becomes
/// its alternatives (see `alternatives::replace`), if it is `replaceable`: the statement itself or
/// a subquery in FROM. Returns whether it replaced a call.
pub(super) unsafe fn rewrite_query(
    query: *mut pg_sys::Query,
    outer_queries: &[*mut pg_sys::Query],
    replaceable: bool,
    rounds: bool,
) -> bool {
    let rtable = PgList::<pg_sys::RangeTblEntry>::from_pg((*query).rtable);
    let top_level = if replaceable && alternatives::is_plain_select(query) {
        top_level_calls((*(*query).jointree).quals)
    } else {
        vec![]
    };
    let from_subqueries = rtable
        .iter_ptr()
        .filter(|&rte| (*rte).rtekind == pg_sys::RTEKind::RTE_SUBQUERY)
        .map(|rte| (*rte).subquery.cast())
        .collect();
    let mut rewrite = Rewrite {
        queries: outer_queries.iter().copied().chain([query]).collect(),
        top_level,
        from_subqueries,
        rounds,
        alternated: None,
        sublinks: false,
        rewritten: false,
    };
    pg_sys::query_tree_mutator_impl(
        query,
        Some(mutate),
        (&raw mut rewrite).cast(),
        pg_sys::QTW_DONT_COPY_QUERY as c_int,
    );
    if let Some((expr, check)) = &rewrite.alternated {
        // Rounds check the best rows of the rest of the query, which has no other call.
        let rounds = rounds && rewrite.top_level.len() == 1;
        alternatives::replace(query, *expr, check, rounds);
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
            let replaceable = rewrite.from_subqueries.contains(&node);
            rewrite.rewritten |=
                rewrite_query(node.cast(), &rewrite.queries, replaceable, rewrite.rounds);
            Some(node)
        }
        NodeTag::T_FuncExpr if is_enforce(node.cast()) => {
            let at_run_time = rewrite.alternated.is_none() && rewrite.top_level.contains(&node);
            inline::check(node.cast(), &rewrite.queries, at_run_time).map(|check| {
                let expr = check.to_expr();
                // Candidates counted while planning leave nothing for the running query to tell.
                let alternated = match &check.candidates {
                    Some(candidates) => candidates.few.is_some(),
                    None => at_run_time && rewrite.rounds && rewrite.top_level.len() == 1,
                };
                if alternated {
                    rewrite.alternated = Some((expr, check));
                }
                rewrite.sublinks = true;
                rewrite.rewritten = true;
                expr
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

unsafe fn is_enforce(call: *mut pg_sys::FuncExpr) -> bool {
    (*call).funcid == functions().enforce
}

/// The analyzed `sql`, a single statement with parameters of `types`.
pub(super) unsafe fn parse_query(sql: &str, types: &[Oid]) -> *mut pg_sys::Query {
    let sql = pg_sys::pstrdup(CString::new(sql).expect("no NUL in SQL").as_ptr());
    let raw = PgList::<pg_sys::RawStmt>::from_pg(pg_sys::pg_parse_query(sql))
        .get_ptr(0)
        .expect("one statement");
    pg_sys::parse_analyze_fixedparams(raw, sql, types.as_ptr(), types.len() as c_int, null_mut())
}

/// The conjunction of `conditions`, which is not empty.
pub(super) unsafe fn make_and(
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
