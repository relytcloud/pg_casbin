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

mod alternatives;
mod candidates;
mod exceptions;
pub(crate) use exceptions::Kept;
mod inline;
mod wrappers;

use crate::EXTSCHEMA;
use crate::matcher::FieldSet;
use crate::model::{Context, Model};
use crate::pg::{any_node, is_node};
use alternatives::QualSite;
use candidates::PlanTime;
use inline::Check;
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
        Spi::connect(|client| {
            let statement = self.prepared_decision(enforce_context, || {
                let types = vec![PgOid::BuiltIn(PgBuiltInOids::TEXTOID); request.len()];
                // Request fields are parameters, the same for the whole statement.
                let sql = self.decision_query(enforce_context, FieldSet::default());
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
    let rewrite = |parse, post_filter| {
        let rewritten = rewrite_query(parse, &[], true, post_filter, &plan_time);
        if rewritten && pg_sys::message_level_is_interesting(pg_sys::DEBUG1 as c_int) {
            let sql = CStr::from_ptr(pg_sys::pg_get_querydef(parse, true));
            debug1!(
                "{EXTSCHEMA} rewrote the query as:\n{sql}",
                sql = sql.to_string_lossy()
            );
        }
        plan(parse)
    };
    let as_written = alternatives::post_filter_enabled()
        .then(|| pg_sys::copyObjectImpl(parse.cast()).cast::<pg_sys::Query>());
    let planned = rewrite(parse, false);
    match as_written {
        Some(as_written) if alternatives::sorts_all_for_limit((*planned).planTree) => {
            // Post-filtering a top-k is worth planning for when it costs less than the query
            // without it, which the plan with it also holds.
            let post_filtered = rewrite(as_written, true);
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
    /// The FROM subqueries of this query.
    from_subqueries: Vec<*mut pg_sys::Node>,
    /// Whether the alternatives of a top-k, in this query or its subqueries, include
    /// post-filtering.
    post_filter: bool,
    plan_time: &'statement PlanTime,
    /// The top-level check that this query's alternatives are for: where it is, and what it was
    /// inlined as.
    with_alternatives: Option<(QualSite, *mut pg_sys::Node, Check)>,
    /// The top-level checks of this query's WHERE, as inlined, with the NULL tests of each.
    where_checks: Vec<(*mut pg_sys::Node, Vec<*mut pg_sys::Node>)>,
    /// Set when a top-level check lists its candidates, which then bound the rows it reads.
    listed: bool,
    /// Set when subqueries were inserted into this query level.
    sublinks: bool,
    /// Set when a call was replaced at this level or in its subqueries.
    rewritten: bool,
}

impl Rewrite<'_> {
    /// Whether this query's alternatives include post-filtering: it checks the best rows of the
    /// rest of the query, which has no top-level call and may read every row.
    fn post_filters(&self) -> bool {
        self.post_filter
            && !self.top_level.is_empty()
            && self
                .top_level
                .iter()
                .all(|&(_, site)| site == QualSite::Where)
    }

    fn is_where_check(&self, qual: *mut pg_sys::Node) -> bool {
        self.where_checks.iter().any(|&(expr, _)| expr == qual)
    }

    /// The quals that `quals` is the AND of, not looking into the WHERE's checks.
    unsafe fn conjuncts_around_checks(&self, quals: *mut pg_sys::Node) -> Vec<*mut pg_sys::Node> {
        if !self.is_where_check(quals)
            && is_node(quals, NodeTag::T_BoolExpr)
            && (*quals.cast::<pg_sys::BoolExpr>()).boolop == pg_sys::BoolExprType::AND_EXPR
        {
            PgList::<pg_sys::Node>::from_pg((*quals.cast::<pg_sys::BoolExpr>()).args)
                .iter_ptr()
                .flat_map(|arg| self.conjuncts_around_checks(arg))
                .collect()
        } else {
            vec![quals]
        }
    }

    /// The top-level checks of `query`'s WHERE as one qual of it, which post-filtering takes for
    /// the check, with their NULL tests.
    unsafe fn where_checks_as_one(
        &self,
        query: *mut pg_sys::Query,
    ) -> (*mut pg_sys::Node, Vec<*mut pg_sys::Node>) {
        let null_tests = self
            .where_checks
            .iter()
            .flat_map(|(_, null_tests)| null_tests.iter().copied())
            .collect();
        if let [(expr, _)] = self.where_checks[..] {
            return (expr, null_tests);
        }
        let quals = &raw mut (*(*query).jointree).quals;
        let (checks, rest): (Vec<_>, Vec<_>) = self
            .conjuncts_around_checks(*quals)
            .into_iter()
            .partition(|&qual| self.is_where_check(qual));
        let all = inline::make_and(checks);
        *quals = inline::make_and(rest.into_iter().chain([all]));
        (all, null_tests)
    }
}

/// Rewrites `query`, given the queries enclosing it (innermost last): each call becomes its
/// check (see `inline::check`), and a query whose best form only the executor can tell becomes
/// its alternatives (see `alternatives::replace`), if it is `replaceable`: the statement itself or
/// a subquery in FROM. Returns whether it replaced a call.
unsafe fn rewrite_query(
    query: *mut pg_sys::Query,
    outer_queries: &[*mut pg_sys::Query],
    replaceable: bool,
    post_filter: bool,
    plan_time: &PlanTime,
) -> bool {
    let rtable = PgList::<pg_sys::RangeTblEntry>::from_pg((*query).rtable);
    let top_level = if replaceable && alternatives::is_plain_select(query) {
        QualSite::all(query)
            .into_iter()
            .flat_map(|site| {
                inline::conjuncts(*site.qual_mut(query), None)
                    .into_iter()
                    .filter(|&qual| is_enforce(qual))
                    .map(move |call| (call, site))
            })
            .collect()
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
        post_filter,
        plan_time,
        with_alternatives: None,
        where_checks: vec![],
        listed: false,
        sublinks: false,
        rewritten: false,
    };
    pg_sys::query_tree_mutator_impl(
        query,
        Some(mutate),
        (&raw mut rewrite).cast(),
        pg_sys::QTW_DONT_COPY_QUERY as c_int,
    );
    if let Some((site, expr, check)) = &rewrite.with_alternatives {
        let post_filtered =
            (rewrite.post_filters() && !rewrite.listed).then(|| rewrite.where_checks_as_one(query));
        alternatives::replace(query, *site, *expr, check, post_filtered);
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
            rewrite.rewritten |= rewrite_query(
                node.cast(),
                &rewrite.queries,
                replaceable,
                rewrite.post_filter,
                rewrite.plan_time,
            );
            Some(node)
        }
        NodeTag::T_FuncExpr if is_enforce(node) => {
            let top_level_site = rewrite
                .top_level
                .iter()
                .find_map(|&(call, site)| (call == node).then_some(site));
            let site = top_level_site.filter(|_| rewrite.with_alternatives.is_none());
            let check = inline::check(
                node.cast(),
                &rewrite.queries,
                rewrite.plan_time,
                site.is_some(),
            );
            check.map(|check| {
                let expr = check.to_expr();
                if top_level_site == Some(QualSite::Where) {
                    rewrite
                        .where_checks
                        .push((expr, check.null_tests().collect()));
                }
                // Candidates counted while planning leave nothing for the executor to tell.
                let with_alternatives = match &check.candidates {
                    Some(candidates) => candidates.gating_qual.is_some(),
                    None => rewrite.post_filters(),
                };
                rewrite.listed |=
                    top_level_site.is_some() && check.candidates.is_some() && !with_alternatives;
                if let Some(site) = site.filter(|_| with_alternatives) {
                    rewrite.with_alternatives = Some((site, expr, check));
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

/// Whether `node` is a call of pgcasbin.enforce().
unsafe fn is_enforce(node: *mut pg_sys::Node) -> bool {
    is_node(node, NodeTag::T_FuncExpr) && (*node.cast::<pg_sys::FuncExpr>()).funcid == enforce_oid()
}
