//! `pgcasbin.enforce()`: a planner hook rewrites each call into plain SQL that the planner can
//! optimize, in one pass over the query (`rewrite`). A call is inlined as its check (`inline`),
//! which starts from the few rows it can allow when it knows them (`candidates`). A query that
//! only knows how best to run when it does is replaced by its `alternatives`.

mod alternatives;
mod candidates;
mod inline;
mod rewrite;

use crate::EXTSCHEMA;
use crate::matcher::FieldSet;
use crate::model::{Context, Model};
use pgrx::datum::DatumWithOid;
use pgrx::pg_sys;
use pgrx::prelude::*;
use std::ffi::{CStr, c_char, c_int};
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
}

static mut PREV_PLANNER_HOOK: pg_sys::planner_hook_type = None;

/// Registers the planner hook and its settings; called once, when the library is loaded.
pub fn init() {
    candidates::register_gucs();
    alternatives::register_gucs();
    rewrite::register_syscache_callback();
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
    if !rewrite::should_rewrite(parse.cast(), null_mut()) {
        return plan(parse);
    }
    candidates::forget_counts();
    let rewrite = |parse, rounds| {
        let rewritten = candidates::with_bound_params(bound_params, || {
            rewrite::rewrite_query(parse, &[], true, rounds)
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
    let as_written = alternatives::rounds_enabled()
        .then(|| pg_sys::copyObjectImpl(parse.cast()).cast::<pg_sys::Query>());
    let planned = rewrite(parse, false);
    match as_written {
        Some(as_written) if alternatives::sorts_all_for_limit((*planned).planTree) => {
            // The rounds of a top-k are worth planning for when they cost less than the query
            // without them, which the plan with them also holds.
            let with_rounds = rewrite(as_written, true);
            let cost = |planned: *mut pg_sys::PlannedStmt| (*(*planned).planTree).total_cost;
            if cost(with_rounds) < 2.0 * cost(planned) {
                with_rounds
            } else {
                planned
            }
        }
        _ => planned,
    }
}
