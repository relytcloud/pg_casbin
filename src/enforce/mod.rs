//! `pgcasbin.enforce()`: a planner hook rewrites each call into plain SQL that the planner can
//! optimize, in one pass over the query.
//!
//! - A call is inlined as its check (`inline`): quals the planner can join with the query.
//!   A call reading no column stays a call, run once per statement.
//! - With few `candidates`, values of the request field read per row that can be allowed, the
//!   check gets a qual that the field is one of them: a semi-join reduction, so the query starts
//!   from the rows they match.
//! - A call that an SQL function of the application wraps is rewritten like one written out
//!   (`wrappers`).
//! - A call in a row-level security policy is rewritten where the policy put it, in the security
//!   quals of its table, which filter the table's rows before any other qual sees them.
//! - A query whose best form only the executor can tell is replaced by its `alternatives`, each
//!   under a gating qual, as a choose-plan operator would: one starting from candidates counted
//!   when it runs, and for a top-k, post-filtering of its best rows.
//! - A query is planned with its checks as quals first. If that plan sorts all rows for a top-k,
//!   it is planned post-filtered as well, and the better plan runs. A query returning values of
//!   an extension's scan, such as a BM25 score, is post-filtered from the start, which keeps the
//!   checks out of that scan.
//! - A query that reads every row of its FROM and WHERE decides them at once where a check per
//!   row would cost more (`unnested`), also under aggregation, whose FROM and WHERE then become
//!   a subquery for alternatives to replace.

mod alternatives;
mod candidates;
mod exceptions;
mod inline;
mod unnested;
mod wrappers;

use crate::EXTSCHEMA;
use crate::matcher::FieldSet;
use crate::model::{Context, Model, Prepared};
use crate::pg::{any_node, is_node};
use alternatives::{PostFiltered, QualSite, WhereChecks};
use candidates::PlanTime;
use inline::Check;
use itertools::Itertools;
use pgrx::PgList;
use pgrx::datum::DatumWithOid;
use pgrx::pg_sys::{self, NodeTag, Oid};
use pgrx::prelude::*;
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
                self.decision_query(enforce_context, FieldSet::default())
            })?;
        Ok(allowed.unwrap_or(false))
    }
}

static mut PREV_PLANNER_HOOK: pg_sys::planner_hook_type = None;

/// Registers the planner hook and its settings; called once, when the library is loaded.
pub fn init() {
    candidates::register_gucs();
    alternatives::register_gucs();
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
    if !any_node(parse.cast(), |node| is_enforce(node)) {
        return plan(parse);
    }
    let plan_time = PlanTime::new(bound_params);
    // A cursor may be closed before its last row.
    let read_to_end = cursor_options & pg_sys::CURSOR_OPT_FAST_PLAN as c_int == 0;
    let rewrite = |parse, post_filtered| {
        let statement = Consumer {
            read_to_end,
            ..Consumer::STATEMENT
        };
        let rewritten = rewrite_query(parse, &[], statement, post_filtered, &plan_time);
        if rewritten.calls && pg_sys::message_level_is_interesting(pg_sys::DEBUG1 as c_int) {
            let sql = CStr::from_ptr(pg_sys::pg_get_querydef(parse, true));
            debug1!(
                "{EXTSCHEMA} rewrote the query as:\n{sql}",
                sql = sql.to_string_lossy()
            );
        }
        (plan(parse), rewritten)
    };
    let as_written = alternatives::post_filter_enabled()
        .then(|| pg_sys::copyObjectImpl(parse.cast()).cast::<pg_sys::Query>());
    let (planned, rewritten) = rewrite(parse, PostFiltered::None);
    match as_written {
        Some(as_written)
            if rewritten.rounds_left_out
                && alternatives::sorts_all_for_limit((*planned).planTree) =>
        {
            // Post-filtering a top-k is worth planning for when it costs less than the query
            // without it, which the plan with it also holds.
            let (post_filtered, _) = rewrite(as_written, PostFiltered::Rounds);
            let cost = |planned: *mut pg_sys::PlannedStmt| {
                let plan = (*planned).planTree;
                (*plan).total_cost + alternatives::uncharged_filter_cost(plan)
            };
            if cost(post_filtered) < 2.0 * cost(planned) {
                post_filtered
            } else {
                planned
            }
        }
        _ => planned,
    }
}

/// How a query's rows are used.
#[derive(Clone, Copy)]
struct Consumer {
    /// Whether the query may be replaced by alternatives: it is the statement itself or a
    /// subquery in FROM.
    replaceable: bool,
    /// Whether every row of it is read, once: up to the statement, it is in FROM, not LATERAL,
    /// of a query without LIMIT.
    read_to_end: bool,
    /// Whether an alternative may start from candidates counted when the query runs.
    candidates_at_run_time: bool,
}

impl Consumer {
    /// Of a statement run to its end.
    const STATEMENT: Self = Consumer {
        replaceable: true,
        read_to_end: true,
        candidates_at_run_time: true,
    };

    /// Of a subquery that is not in FROM.
    const EXPRESSION: Self = Consumer {
        replaceable: false,
        read_to_end: false,
        candidates_at_run_time: false,
    };
}

/// `sql`, a query, as it is rewritten with every alternative post-filtered.
#[cfg(any(test, feature = "pg_test"))]
pub(crate) fn post_filtered_sql(sql: &str) -> String {
    unsafe {
        let query = inline::parse_query(sql, &[]);
        let plan_time = PlanTime::new(null_mut());
        rewrite_query(
            query,
            &[],
            Consumer::STATEMENT,
            PostFiltered::All,
            &plan_time,
        );
        CStr::from_ptr(pg_sys::pg_get_querydef(query, false))
            .to_string_lossy()
            .into_owned()
    }
}

thread_local! {
    /// The oid of pgcasbin.enforce(): InvalidOid until looked up, and again once pg_proc changes.
    static ENFORCE_OID: Cell<Oid> = Cell::default();
}

unsafe extern "C-unwind" fn on_syscache(_arg: pg_sys::Datum, _cacheid: c_int, _hashvalue: u32) {
    ENFORCE_OID.take();
    exceptions::forget();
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

struct Rewrite<'statement> {
    /// This query and those enclosing it, innermost last.
    queries: Vec<*mut pg_sys::Query>,
    /// The enforce calls that are top-level quals of this query, and where, if it may be
    /// replaced by alternatives: a plain SELECT that is the statement itself or a subquery in
    /// FROM.
    top_level: Vec<(*mut pg_sys::Node, QualSite)>,
    /// The FROM subqueries of this query, and how it uses each.
    from_subqueries: Vec<(*mut pg_sys::Node, Consumer)>,
    /// Whether the query reads every row of its FROM and WHERE: its own rows are read to the
    /// end, and it has no LIMIT or is post-filtered, which reads them all for one.
    reads_all_rows: bool,
    candidates_at_run_time: bool,
    /// Which alternatives of this query are post-filtered.
    post_filtered: PostFiltered,
    /// Which of its subqueries are, unless they return values of an extension's scan.
    subquery_post_filtered: PostFiltered,
    plan_time: &'statement PlanTime,
    /// The checks that `top_level` calls were inlined as: where each is, and its expression.
    top_level_checks: Vec<(QualSite, *mut pg_sys::Node, Check)>,
    /// Set when subqueries were inserted into this query level.
    sublinks: bool,
    rewritten: Rewritten,
}

/// What rewriting a query and its subqueries did.
#[derive(Clone, Copy, Default)]
struct Rewritten {
    /// Whether a call was replaced.
    calls: bool,
    /// Whether a query whose checks could be post-filtered was left without it.
    rounds_left_out: bool,
}

impl Rewrite<'_> {
    /// Whether this query's alternatives include post-filtering: it checks rows of the rest of
    /// the query, which has no top-level call and may read every row.
    fn post_filters(&self) -> bool {
        self.post_filtered != PostFiltered::None && self.may_post_filter()
    }

    /// Whether this query's top-level calls are all in its WHERE.
    fn may_post_filter(&self) -> bool {
        !self.top_level.is_empty()
            && self
                .top_level
                .iter()
                .all(|&(_, site)| site == QualSite::Where)
    }

    /// Whether this query's alternatives may decide its checks for all rows at once.
    fn may_unnest(&self) -> bool {
        self.reads_all_rows && self.may_post_filter()
    }

    /// Whether top-level `check` is one this query's alternatives are for: only the executor can
    /// tell whether its candidates are few, or it has none and is post-filtered.
    fn takes_alternatives(&self, check: &Check) -> bool {
        match &check.candidates {
            Some(candidates) => candidates.gating_qual.is_some(),
            None => self.post_filters(),
        }
    }

    /// The top-level checks of `query`'s WHERE, made one qual of it for post-filtering to take
    /// out.
    unsafe fn where_checks_as_one(&self, query: *mut pg_sys::Query) -> WhereChecks<'_> {
        let exprs = self
            .top_level_checks
            .iter()
            .map(|&(_, expr, _)| expr)
            .collect_vec();
        let quals = &raw mut (*(*query).jointree).quals;
        let (checks, rest): (Vec<_>, Vec<_>) = inline::conjuncts(*quals, &exprs)
            .into_iter()
            .partition(|qual| exprs.contains(qual));
        let all = inline::make_and(checks);
        *quals = inline::make_and(rest.into_iter().chain([all]));
        WhereChecks {
            expr: all,
            checks: self
                .top_level_checks
                .iter()
                .map(|(_, _, check)| check)
                .collect(),
            post_filtered: self.post_filtered,
        }
    }
}

/// Rewrites `query`, given the queries enclosing it (innermost last): each call becomes its
/// check (see `inline::check`), and a query whose best form only the executor can tell becomes
/// its alternatives (see `alternatives::replace`), if its `consumer` allows.
unsafe fn rewrite_query(
    query: *mut pg_sys::Query,
    outer_queries: &[*mut pg_sys::Query],
    consumer: Consumer,
    post_filtered: PostFiltered,
    plan_time: &PlanTime,
) -> Rewritten {
    let Consumer {
        replaceable,
        read_to_end,
        candidates_at_run_time,
    } = consumer;
    let reads_to_end = read_to_end && (*query).limitCount.is_null();
    // Aggregation over a check takes the alternative that decides all rows at once, no other.
    let pushed_down = replaceable
        && reads_to_end
        && has_where_calls_alone(query)
        && alternatives::push_down_from_where(query);
    let rtable = PgList::<pg_sys::RangeTblEntry>::from_pg((*query).rtable);
    let top_level = if replaceable && alternatives::is_plain_select(query) {
        QualSite::all(query)
            .into_iter()
            .flat_map(|site| {
                inline::conjuncts(*site.qual_mut(query), &[])
                    .into_iter()
                    .filter(|&qual| is_enforce(qual))
                    .map(move |call| (call, site))
            })
            .collect()
    } else {
        vec![]
    };
    let own_post_filtered =
        if !top_level.is_empty() && alternatives::returns_values_of_extension_scan(query) {
            PostFiltered::All
        } else {
            post_filtered
        };
    let from_subqueries = rtable
        .iter_ptr()
        .filter(|&rte| (*rte).rtekind == pg_sys::RTEKind::RTE_SUBQUERY)
        .map(|rte| {
            let consumer = Consumer {
                replaceable: true,
                read_to_end: reads_to_end && !(*rte).lateral,
                candidates_at_run_time: !pushed_down,
            };
            ((*rte).subquery.cast(), consumer)
        })
        .collect();
    let mut rewrite = Rewrite {
        queries: outer_queries.iter().copied().chain([query]).collect(),
        top_level,
        from_subqueries,
        reads_all_rows: read_to_end
            && ((*query).limitCount.is_null() || own_post_filtered != PostFiltered::None),
        candidates_at_run_time,
        post_filtered: own_post_filtered,
        subquery_post_filtered: post_filtered,
        plan_time,
        top_level_checks: vec![],
        sublinks: false,
        rewritten: Rewritten::default(),
    };
    rewrite.rewritten.rounds_left_out =
        own_post_filtered == PostFiltered::None && rewrite.may_post_filter();
    pg_sys::query_tree_mutator_impl(
        query,
        Some(mutate),
        (&raw mut rewrite).cast(),
        pg_sys::QTW_DONT_COPY_QUERY as c_int,
    );
    let checks = &rewrite.top_level_checks;
    let unnests = rewrite.may_unnest() && checks.iter().any(|(_, _, c)| c.unnested.is_some());
    if let Some((site, expr, check)) = checks
        .iter()
        .find(|(_, _, check)| rewrite.takes_alternatives(check))
        .or(checks.first().filter(|_| unnests))
    {
        let where_checks =
            (rewrite.post_filters() || unnests).then(|| rewrite.where_checks_as_one(query));
        alternatives::replace(query, *site, *expr, check, where_checks);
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
            let consumer = rewrite
                .from_subqueries
                .iter()
                .find_map(|&(subquery, consumer)| (subquery == node).then_some(consumer))
                .unwrap_or(Consumer::EXPRESSION);
            let subquery = rewrite_query(
                node.cast(),
                &rewrite.queries,
                consumer,
                rewrite.subquery_post_filtered,
                rewrite.plan_time,
            );
            rewrite.rewritten.calls |= subquery.calls;
            rewrite.rewritten.rounds_left_out |= subquery.rounds_left_out;
            Some(node)
        }
        NodeTag::T_FuncExpr if is_enforce(node) => {
            let top_level_site = rewrite
                .top_level
                .iter()
                .find_map(|&(call, site)| (call == node).then_some(site));
            // One check's candidates are left to the executor, the first's that can be.
            let at_run_time = top_level_site.is_some()
                && rewrite.candidates_at_run_time
                && !rewrite
                    .top_level_checks
                    .iter()
                    .any(|(_, _, check)| rewrite.takes_alternatives(check));
            let check = inline::check(
                node.cast(),
                &rewrite.queries,
                rewrite.plan_time,
                at_run_time,
                top_level_site.is_some() && rewrite.may_unnest(),
            );
            check.map(|check| {
                let expr = check.to_expr();
                if let Some(site) = top_level_site {
                    rewrite.top_level_checks.push((site, expr, check));
                }
                rewrite.sublinks = true;
                rewrite.rewritten.calls = true;
                expr
            })
        }
        _ => None,
    };
    new.unwrap_or_else(|| pg_sys::expression_tree_mutator_impl(node, Some(mutate), context))
}

/// Whether `query` is a SELECT that is not plain, as aggregation makes it, with calls as
/// top-level quals of its WHERE, and of no policy.
unsafe fn has_where_calls_alone(query: *mut pg_sys::Query) -> bool {
    let has_calls = |site: QualSite| {
        inline::conjuncts(*site.qual_mut(query), &[])
            .into_iter()
            .any(|qual| is_enforce(qual))
    };
    (*query).commandType == pg_sys::CmdType::CMD_SELECT
        && !(*query).jointree.is_null()
        && !alternatives::is_plain_select(query)
        && QualSite::all(query)
            .into_iter()
            .all(|site| has_calls(site) == (site == QualSite::Where))
}

/// Whether `node` is a call of pgcasbin.enforce().
unsafe fn is_enforce(node: *mut pg_sys::Node) -> bool {
    is_node(node, NodeTag::T_FuncExpr) && (*node.cast::<pg_sys::FuncExpr>()).funcid == enforce_oid()
}
