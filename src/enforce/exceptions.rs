//! A check by its field's default decision: a model whose decision the planner cannot unnest
//! into joins, such as one by priority, is decided per row by a subquery, which costs a scan of
//! many rows a rule lookup each. The values of the field that no rule names are all decided
//! alike, so the check decides the named ones alone, once per statement, and a row's decision is
//! the default unless its value is among those decided otherwise:
//!
//! ```sql
//! coalesce((<values decided otherwise, as jsonb keys> ? field) <> <default decision>, <decision>)
//! ```
//!
//! `pgcasbin._exceptions()` and `pgcasbin._default_decision()` select them with plans the session
//! keeps, so a statement plans two function calls. The exceptions are NULL, leaving the decision
//! to the subquery, when many values are named or a rule tells the others apart.

use super::candidates::{
    Key, PlanTime, bind_params, candidate_limit, count_candidates, is_deterministic, looks_up,
};
use super::inline::{inline_expr, make_text_const};
use crate::EXTSCHEMA;
use crate::matcher::{ExceptionQueries, FieldSet};
use crate::model::{Context, Model, Prepared};
use crate::pg::Quote;
use itertools::Itertools;
use pgrx::JsonB;
use pgrx::datum::DatumWithOid;
use pgrx::pg_sys::{self, Oid};
use pgrx::prelude::*;
use std::cell::Cell;
use std::ffi::{CString, c_int};
use std::ptr::null_mut;

thread_local! {
    /// The oid of pgcasbin._exceptions(): InvalidOid until looked up, and again once pg_proc
    /// changes.
    static EXCEPTIONS_OID: Cell<Oid> = Cell::default();
}

pub(super) fn forget() {
    EXCEPTIONS_OID.take();
}

/// Whether the extension as created in this database has pgcasbin._exceptions().
unsafe fn has_exceptions_function() -> bool {
    let cached = EXCEPTIONS_OID.get();
    if cached != pg_sys::InvalidOid {
        return true;
    }
    let name = CString::new(format!("{EXTSCHEMA}._exceptions")).expect("no NUL in a name");
    let name = pg_sys::stringToQualifiedNameList(name.as_ptr(), null_mut());
    let args = [
        pg_sys::TEXTOID,
        pg_sys::TEXTARRAYOID,
        pg_sys::INT4OID,
        pg_sys::TEXTARRAYOID,
        pg_sys::TEXTOID,
        pg_sys::INT8OID,
    ];
    let oid = pg_sys::LookupFuncName(name, args.len() as c_int, args.as_ptr(), true);
    EXCEPTIONS_OID.set(oid);
    oid != pg_sys::InvalidOid
}

/// The one field of request `fields` that reads columns of `query`, and what it reads, if
/// `enforce_context` has a default decision for it to decide rows by. None also if the query
/// looks one value of it up, which is cheaper decided as it is.
unsafe fn default_decided_field(
    model: &Model,
    enforce_context: Context,
    fields: &[*mut pg_sys::Node],
    query: *mut pg_sys::Query,
) -> Option<(usize, Key)> {
    let field = fields
        .iter()
        .positions(|&e| pg_sys::contain_var_clause(e))
        .exactly_one()
        .ok()?;
    let key = Key::new(fields[field]);
    if candidate_limit() == 0 || !is_deterministic(key.expr) || looks_up(query, key.expr) {
        return None;
    }
    model.field_queries(enforce_context, field).exceptions?;
    has_exceptions_function().then_some((field, key))
}

/// The decision of request `fields` in `enforce_context`, which `decision_query` selects per row,
/// by the default decision of the one field reading columns of `query`. None if the model has no
/// default decision for it (see `default_decided_field`).
pub(super) unsafe fn decision(
    model: &Model,
    enforce_context: Context,
    fields: &[*mut pg_sys::Node],
    query: *mut pg_sys::Query,
    decision_query: &str,
) -> Option<*mut pg_sys::Node> {
    let limit = candidate_limit();
    let (field, key) = default_decided_field(model, enforce_context, fields, query)?;
    let Context { r, p, e, m } = enforce_context;
    let context = [r.to_string(), p.to_string(), e.to_string(), m.to_string()]
        .into_iter()
        .map(|k| k.quote_literal())
        .join(", ");
    let request = (1..=fields.len())
        .map(|k| {
            if k == field + 1 {
                "NULL".to_owned()
            } else {
                format!("${k}")
            }
        })
        .join(", ");
    let call = |function: &str, arguments: &str| {
        format!(
            "(SELECT {EXTSCHEMA}.{function}({model}, ARRAY['', {context}], {field}, \
             ARRAY[{request}]::text[], ${prefix}{arguments}))",
            model = model.name.quote_literal(),
            field = field as i32,
            prefix = fields.len() + 1
        )
    };
    let sql = format!(
        "SELECT COALESCE(({exceptions} OPERATOR(pg_catalog.?) ${field_param}) \
         OPERATOR(pg_catalog.<>) {default_decision}, {decision})",
        exceptions = call("_exceptions", &format!(", {limit}")),
        default_decision = call("_default_decision", ""),
        field_param = field + 1,
        decision = decision_query
            .strip_prefix("select ")
            .expect("a decision query selects its decision")
    );
    let types = vec![pg_sys::TEXTOID; fields.len() + 1];
    let prefix = key.prefix.unwrap_or_else(|| make_text_const(Some("")));
    let elements = fields.iter().copied().chain([prefix]).collect_vec();
    Some(inline_expr(&sql, &types, &elements))
}

/// Whether `decision` leaves rows to its subquery, as it does where the exceptions are NULL.
pub(super) enum Undecided {
    Never,
    Always,
    /// Where this qual, which reads no row, holds.
    AtRunTime(*mut pg_sys::Node),
}

/// Whether `decision` leaves the rows of request `fields` to its subquery: told while planning
/// if the other fields are known then, and always if `decision` is None.
pub(super) unsafe fn undecided(
    model: &Model,
    enforce_context: Context,
    fields: &[*mut pg_sys::Node],
    query: *mut pg_sys::Query,
    plan_time: &PlanTime,
) -> Undecided {
    let Some((field, key)) = default_decided_field(model, enforce_context, fields, query) else {
        return Undecided::Always;
    };
    let queries = model
        .field_queries(enforce_context, field)
        .exceptions
        .expect("a default decision");
    let limit = candidate_limit();
    let undecided_condition = format!(
        "NOT ({listed_condition})",
        listed_condition = listed_condition(
            &queries,
            &named_query(&queries, fields.len()),
            &limit.to_string()
        )
    );
    let prefix = key.prefix.unwrap_or_else(|| make_text_const(Some("")));
    // The queries read the other fields.
    let elements = fields
        .iter()
        .enumerate()
        .map(|(i, &e)| if i == field { make_text_const(None) } else { e })
        .chain([prefix])
        .collect_vec();
    let known: Option<Vec<Option<String>>> = elements
        .iter()
        .enumerate()
        .map(|(i, &e)| {
            if i == field {
                Some(None)
            } else {
                plan_time.known_text(e).map(Some)
            }
        })
        .collect();
    match known {
        Some(values) if pg_sys::ActiveSnapshotSet() => {
            let count_query =
                format!("SELECT pg_catalog.count(*) FILTER (WHERE {undecided_condition})");
            let kept = Prepared::Undecided(enforce_context, field, limit);
            let values = values.iter().map(Option::as_deref).collect_vec();
            let generic = pg_sys::PlanCacheMode::PLAN_CACHE_MODE_FORCE_GENERIC_PLAN as c_int;
            // Planned per request, the statement would cost more than it saves.
            let count = crate::pg::scope(&raw mut pg_sys::plan_cache_mode, generic, || {
                count_candidates(plan_time, model, Some(kept), count_query, &values)
            });
            match count {
                0 => Undecided::Never,
                _ => Undecided::Always,
            }
        }
        _ => {
            let types = vec![pg_sys::TEXTOID; elements.len()];
            let sql = format!("SELECT {undecided_condition}");
            Undecided::AtRunTime(inline_expr(&sql, &types, &elements))
        }
    }
}

/// `select v ..`: the values that rules name and that start with the prefix, parameter
/// `$arity+1`.
fn named_query(queries: &ExceptionQueries, arity: usize) -> String {
    format!(
        "SELECT v FROM ({named_query}) named(v) WHERE pg_catalog.starts_with(v, ${prefix})",
        named_query = queries
            .named_query
            .as_deref()
            .unwrap_or("select null::text where false"),
        prefix = arity + 1
    )
}

/// Whether the exceptions are listed: `named_query` selects at most `limit` values, and no rule
/// tells the others apart.
fn listed_condition(queries: &ExceptionQueries, named_query: &str, limit: &str) -> String {
    let not_varying = queries
        .varying_condition
        .as_ref()
        .map_or_else(String::new, |varying| format!("NOT ({varying}) AND "));
    format!(
        "{not_varying}(SELECT pg_catalog.count(*) <= {limit} \
         FROM ({named_query} LIMIT {limit} + 1) named)"
    )
}

/// `select <exceptions>` of request field `field` in `enforce_context`: with the other fields as
/// $1..$n, a prefix of the field's values as $n+1 and a limit as $n+2, the named values with the
/// prefix that are not decided as those no rule names, as the keys of a jsonb object. NULL if
/// more values than the limit are named, or a rule tells the others apart.
fn exceptions_query(model: &Model, enforce_context: Context, field: usize) -> Option<String> {
    let queries = model.field_queries(enforce_context, field).exceptions?;
    let arity = model.requests[enforce_context.r].len();
    let named_query = named_query(&queries, arity);
    let listed_condition = listed_condition(
        &queries,
        &named_query,
        &format!("${limit}", limit = arity + 2),
    );
    let decision_query = model.decision_query(enforce_context, FieldSet::from_iter([field]));
    let named_decision = bind_params(
        decision_query
            .strip_prefix("select ")
            .expect("a decision query selects its decision"),
        |k| (k == field + 1).then(|| "named.v".into()),
    );
    Some(format!(
        "SELECT CASE WHEN {listed_condition}
         THEN (SELECT COALESCE(pg_catalog.jsonb_object_agg(named.v, 1), '{{}}')
               FROM (SELECT DISTINCT v FROM ({named_query}) named) named
               WHERE ({named_decision}) OPERATOR(pg_catalog.<>) ({default_decision_query})) END",
        default_decision_query = queries.default_decision_query
    ))
}

/// The value that the statement `kept` of request field `field` selects in enforce context
/// `context` of `model`, given the other fields in `request`, `prefix` and, for the exceptions, `max`.
/// NULL if one of the other fields is.
fn select_kept<T: FromDatum + IntoDatum>(
    kept: fn(Context, usize) -> Prepared,
    model: &str,
    context: &[String],
    field: i32,
    request: &[Option<String>],
    prefix: &str,
    max: Option<i64>,
) -> Result<Option<T>, crate::Error> {
    let field = usize::try_from(field).expect("a field index");
    if request
        .iter()
        .enumerate()
        .any(|(i, v)| i != field && v.is_none())
    {
        return Ok(None);
    }
    crate::pg::privileged(|| {
        let compiled =
            Model::cached(model)?.ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
        let names: Vec<&str> = context.iter().map(String::as_str).collect();
        let [context, r, p, e, m] = names[..] else {
            panic!("context lists context, r, p, e and m");
        };
        let enforce_context = compiled.context(context, [r, p, e, m])?;
        let kept = kept(enforce_context, field);
        let args: Vec<DatumWithOid> = request
            .iter()
            .map(|v| v.as_deref().into())
            .chain([prefix.into()])
            .chain(max.map(Into::into))
            .collect();
        let query = || {
            match kept {
                Prepared::Exceptions(..) => exceptions_query(&compiled, enforce_context, field),
                _ => compiled
                    .field_queries(enforce_context, field)
                    .exceptions
                    .map(|queries| queries.default_decision_query.clone()),
            }
            .expect("enforce asks only for fields with a default decision")
        };
        let generic = pg_sys::PlanCacheMode::PLAN_CACHE_MODE_FORCE_GENERIC_PLAN as c_int;
        // Planned per request, the statement would cost more than it saves.
        let selected = unsafe {
            crate::pg::scope(&raw mut pg_sys::plan_cache_mode, generic, || {
                compiled.select_prepared(Some(kept), &args, query)
            })
        };
        Ok(selected?)
    })
}

/// ```sql
/// pgcasbin._exceptions(
///   model text, context text[], field int, request text[], prefix text, max bigint
/// ) returns jsonb
/// ```
///
/// Inlined enforce reads it. The values of request field `field` (from 0) that start with
/// `prefix`, are named by rules and are not decided as `_default_decision()`, as the keys of an
/// object, in enforce context `context` (`[context, r, p, e, m]` as enforce takes them) given the
/// other fields in `request`. NULL if more than `max` values are named, or if the values with the
/// prefix that no rule names are not all decided alike.
#[pg_extern(stable, parallel_safe, name = "_exceptions")]
fn exceptions(
    model: &str,
    context: Vec<String>,
    field: i32,
    request: Vec<Option<String>>,
    prefix: &str,
    max: i64,
) -> Result<Option<JsonB>, crate::Error> {
    select_kept(
        Prepared::Exceptions,
        model,
        &context,
        field,
        &request,
        prefix,
        Some(max),
    )
}

/// ```sql
/// pgcasbin._default_decision(
///   model text, context text[], field int, request text[], prefix text
/// ) returns bool
/// ```
///
/// Inlined enforce reads it with `_exceptions()`, whose arguments it takes: the decision of a
/// value of the field that starts with `prefix` and that no rule names.
#[pg_extern(stable, parallel_safe, name = "_default_decision")]
fn default_decision(
    model: &str,
    context: Vec<String>,
    field: i32,
    request: Vec<Option<String>>,
    prefix: &str,
) -> Result<Option<bool>, crate::Error> {
    select_kept(
        Prepared::DefaultDecision,
        model,
        &context,
        field,
        &request,
        prefix,
        None,
    )
}
