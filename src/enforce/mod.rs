//! `pgcasbin.enforce()`: a planner hook rewrites each call into plain SQL that the planner can
//! optimize, in one pass over the query.
//!
//! - A call reading columns is inlined as a semi-join of its rows with the keys the rules allow
//!   (`inline`). A call reading no column stays a call, run once per statement.
//! - A call that an SQL function of the application wraps is rewritten like one written out
//!   (`wrappers`).
//! - A call in a row-level security policy is rewritten where the policy put it, in the security
//!   quals of its table, which filter the table's rows before any other qual sees them.

mod inline;
mod wrappers;

use crate::EXTSCHEMA;
use crate::model::{Context, Model, Prepared};
use crate::pg::{any_node, is_node};
use inline::Site;
use pgrx::datum::DatumWithOid;
use pgrx::pg_sys::{self, NodeTag, Oid};
use pgrx::prelude::*;
use pgrx::{PgBox, PgList};
use std::cell::Cell;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr::null_mut;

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
        let compiled =
            Model::cached(model)?.ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
        let enforce_context = compiled.context(context, [r, p, e, m])?;
        let expected = compiled.requests[enforce_context.r].len();
        (fields.len() == expected).ok_or_else(|| crate::Error::RequestFields {
            model: model.to_owned(),
            expected,
            got: fields.len(),
        })?;
        compiled.enforce(enforce_context, &fields)
    })
}

impl Model {
    /// Decides a request (fields $1..$n, none NULL) with the prepared decision query of `enforce_context`.
    fn enforce(&self, enforce_context: Context, request: &[&str]) -> Result<bool, crate::Error> {
        let args: Vec<DatumWithOid> = request.iter().map(|&v| v.into()).collect();
        // Request fields are parameters, the same for the whole statement.
        let allowed =
            self.select_prepared(Some(Prepared::Decision(enforce_context)), &args, || {
                self.decision_query(enforce_context)
            })?;
        Ok(allowed.unwrap_or(false))
    }
}

static mut PREV_PLANNER_HOOK: pg_sys::planner_hook_type = None;

/// Registers the planner hook; called once, when the library is loaded.
pub fn init() {
    register_syscache_callback();
    register_planner_hook();
}

fn register_planner_hook() {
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
    wrappers::inline_calls(parse);
    if rewrite_query(parse, 0, false)
        && pg_sys::message_level_is_interesting(pg_sys::DEBUG1 as c_int)
    {
        let sql = CStr::from_ptr(pg_sys::pg_get_querydef(parse, true));
        debug1!(
            "{EXTSCHEMA} rewrote the query as:\n{sql}",
            sql = sql.to_string_lossy()
        );
    }
    plan(parse)
}

thread_local! {
    /// The oid of pgcasbin.enforce(): InvalidOid until looked up, and again once pg_proc changes.
    static ENFORCE_OID: Cell<Oid> = Cell::default();
}

unsafe extern "C-unwind" fn on_syscache(_arg: pg_sys::Datum, _cacheid: c_int, _hashvalue: u32) {
    ENFORCE_OID.take();
    wrappers::forget();
}

/// Forgets the function oid and the wrappers whenever pg_proc changes, e.g. by (re)creating the
/// extension or a wrapper.
fn register_syscache_callback() {
    unsafe {
        pg_sys::CacheRegisterSyscacheCallback(
            pg_sys::SysCacheIdentifier::PROCOID as c_int,
            Some(on_syscache),
            pg_sys::Datum::from(0),
        );
    }
}

unsafe fn enforce_oid() -> Oid {
    let cached = ENFORCE_OID.get();
    if cached != pg_sys::InvalidOid {
        return cached;
    }
    let name = CString::new(format!("{EXTSCHEMA}.enforce")).expect("no NUL in a name");
    let name = pg_sys::stringToQualifiedNameList(name.as_ptr(), null_mut());
    let text = pg_sys::TEXTOID;
    let args = [pg_sys::TEXTARRAYOID, text, text, text, text, text, text];
    let oid = pg_sys::LookupFuncName(name, args.len() as c_int, args.as_ptr(), true);
    ENFORCE_OID.set(oid);
    oid
}

struct Rewrite {
    /// The query as written, which key domains are taken from.
    as_written: *mut pg_sys::Query,
    /// How many of the queries enclosing its subqueries, from the query itself, only read (see
    /// `inline::reads_only`).
    reading_levels: usize,
    /// The calls in the query's FROM: in a join condition or a security qual.
    calls_in_from: Vec<*mut pg_sys::Node>,
    /// The calls that filter rows, for which NULL is false: the top-level quals of the WHERE, a
    /// join condition or a security qual.
    filtering_calls: Vec<*mut pg_sys::Node>,
    /// Whether a call was replaced.
    calls: bool,
    /// The subqueries of EXISTS and IN, which are true for a row however often it repeats.
    existence_tests: Vec<*mut pg_sys::Node>,
    /// The quals of the WHERE, if the query's rows may repeat (see `inline::rows_may_repeat`).
    where_quals: Vec<*mut pg_sys::Node>,
    /// The allowed keys that checks join with the query's rows, to add to its FROM.
    allowed_from_items: Vec<*mut pg_sys::RangeTblEntry>,
    /// The calls that filter the query's rows by what the rules match (see
    /// `inline::row_filtered_calls`).
    row_filtered_calls: Vec<*mut pg_sys::Node>,
    /// What the checks that replaced them add to the query.
    rule_filters: inline::RuleFilters,
    /// The checks that replaced calls of this query level.
    checks: Vec<*mut pg_sys::Node>,
    /// Set when subqueries were inserted into this query level.
    sublinks: bool,
}

/// Rewrites `query` and its subqueries: each call becomes its check (see `inline::check`).
/// `enclosing_reads` is how many of the queries enclosing it, from the nearest, only read, and
/// `existence_test` whether it is the subquery of an EXISTS or IN.
/// Returns whether a call was replaced.
unsafe fn rewrite_query(
    query: *mut pg_sys::Query,
    enclosing_reads: usize,
    existence_test: bool,
) -> bool {
    if !any_node(query.cast(), |node| is_enforce(node)) {
        return false;
    }
    let mut calls_in_from = vec![];
    let mut collect_calls = |node: *mut pg_sys::Node| {
        any_node(node, |node| {
            if is_enforce(node) {
                calls_in_from.push(node);
            }
            false
        });
    };
    if let Some(jointree) = (*query).jointree.as_ref() {
        collect_calls(jointree.fromlist.cast());
    }
    let rtable = PgList::<pg_sys::RangeTblEntry>::from_pg((*query).rtable);
    for rte in rtable.iter_ptr() {
        collect_calls((*rte).securityQuals.cast());
    }
    let mut filtering_calls = vec![];
    let mut collect_filtering_calls = |quals: *mut pg_sys::Node| {
        filtering_calls.extend(
            inline::conjuncts(quals, &[])
                .into_iter()
                .filter(|&qual| is_enforce(qual)),
        );
    };
    if let Some(jointree) = (*query).jointree.as_ref() {
        collect_filtering_calls(jointree.quals);
        any_node(jointree.fromlist.cast(), |node| {
            if is_node(node, NodeTag::T_JoinExpr) {
                collect_filtering_calls((*node.cast::<pg_sys::JoinExpr>()).quals);
            }
            false
        });
    }
    for rte in rtable.iter_ptr() {
        for qual in PgList::<pg_sys::Node>::from_pg((*rte).securityQuals).iter_ptr() {
            collect_filtering_calls(qual);
        }
    }
    let row_filtered_calls = match (*query).jointree.as_ref() {
        Some(jointree) => {
            let where_calls = inline::conjuncts(jointree.quals, &[])
                .into_iter()
                .filter(|&qual| is_enforce(qual))
                .collect::<Vec<_>>();
            inline::row_filtered_calls(query, &where_calls, enclosing_reads)
        }
        None => vec![],
    };
    let mut rewrite = Rewrite {
        as_written: pg_sys::copyObjectImpl(query.cast()).cast(),
        reading_levels: if inline::reads_only(query) {
            enclosing_reads + 1
        } else {
            0
        },
        calls_in_from,
        filtering_calls,
        calls: false,
        existence_tests: vec![],
        where_quals: match (*query).jointree.as_ref() {
            Some(jointree) if existence_test && inline::rows_may_repeat(query) => {
                inline::conjuncts(jointree.quals, &[])
            }
            _ => vec![],
        },
        allowed_from_items: vec![],
        row_filtered_calls,
        rule_filters: inline::RuleFilters::default(),
        checks: vec![],
        sublinks: false,
    };
    pg_sys::query_tree_mutator_impl(
        query,
        Some(mutate),
        (&raw mut rewrite).cast(),
        pg_sys::QTW_DONT_COPY_QUERY as c_int,
    );
    if rewrite.sublinks {
        (*query).hasSubLinks = true;
    }
    let few_keys = inline::add_rule_filters(
        query,
        rewrite.as_written,
        rewrite.rule_filters,
        enclosing_reads,
    );
    inline::filter_top_k_by_allowed_among_keys(query, &rewrite.checks);
    inline::select_allowed_read_once(query, &rewrite.checks);
    for from_item in rewrite.allowed_from_items {
        (*query).rtable = pg_sys::lappend((*query).rtable, from_item.cast());
        let mut table = PgBox::<pg_sys::RangeTblRef>::alloc_node(NodeTag::T_RangeTblRef);
        table.rtindex = pg_sys::list_length((*query).rtable);
        let from_list = &raw mut (*(*query).jointree).fromlist;
        *from_list = pg_sys::lappend(*from_list, table.into_pg().cast());
    }
    if let Some(few_keys) = few_keys {
        inline::fetch_rows_of_few_keys(query, few_keys);
    }
    rewrite.calls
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
            let existence_test = rewrite.existence_tests.contains(&node);
            rewrite.calls |= rewrite_query(node.cast(), rewrite.reading_levels, existence_test);
            Some(node)
        }
        NodeTag::T_SubLink => {
            let sublink = node.cast::<pg_sys::SubLink>();
            if matches!(
                (*sublink).subLinkType,
                pg_sys::SubLinkType::EXISTS_SUBLINK | pg_sys::SubLinkType::ANY_SUBLINK
            ) {
                rewrite.existence_tests.push((*sublink).subselect);
            }
            None
        }
        NodeTag::T_FuncExpr if is_enforce(node) => {
            let site = if rewrite.calls_in_from.contains(&node) {
                Site::TableRows
            } else {
                Site::JoinedRows
            };
            let filters_rows = rewrite.filtering_calls.contains(&node);
            let enclosing_reads = rewrite.reading_levels.saturating_sub(1);
            let ordinal = rewrite.checks.len() + 1;
            let allowed_from_items = rewrite
                .where_quals
                .contains(&node)
                .then_some(&mut rewrite.allowed_from_items);
            let filters_by_rules = rewrite.row_filtered_calls.contains(&node);
            inline::check(
                node.cast(),
                rewrite.as_written,
                site,
                filters_rows,
                enclosing_reads,
                allowed_from_items,
                filters_by_rules.then_some(&mut rewrite.rule_filters),
                ordinal,
            )
            .inspect(|&check| {
                rewrite.sublinks = true;
                rewrite.calls = true;
                rewrite.checks.push(check);
            })
        }
        NodeTag::T_BoolExpr
            if (*node.cast::<pg_sys::BoolExpr>()).boolop != pg_sys::BoolExprType::NOT_EXPR =>
        {
            let is_and =
                (*node.cast::<pg_sys::BoolExpr>()).boolop == pg_sys::BoolExprType::AND_EXPR;
            let node = if is_and {
                inline::make_and(inline::conjuncts(node, &[]))
            } else {
                node
            };
            let bool_expr = pg_sys::expression_tree_mutator_impl(node, Some(mutate), context)
                .cast::<pg_sys::BoolExpr>();
            let checks = &(*context.cast::<Rewrite>()).checks;
            let quals = PgList::<pg_sys::Node>::from_pg((*bool_expr).args);
            let quals = if is_and {
                inline::chain_allowed(quals.iter_ptr(), checks)
            } else {
                inline::union_allowed(quals.iter_ptr(), checks)
            };
            Some(if let [qual] = quals[..] {
                qual
            } else {
                (*bool_expr).args = quals
                    .into_iter()
                    .fold(null_mut(), |list, qual| pg_sys::lappend(list, qual.cast()));
                bool_expr.cast()
            })
        }
        _ => None,
    };
    new.unwrap_or_else(|| pg_sys::expression_tree_mutator_impl(node, Some(mutate), context))
}

/// Whether `node` is a call of pgcasbin.enforce().
unsafe fn is_enforce(node: *mut pg_sys::Node) -> bool {
    is_node(node, NodeTag::T_FuncExpr) && (*node.cast::<pg_sys::FuncExpr>()).funcid == enforce_oid()
}
