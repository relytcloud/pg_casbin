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

use super::candidates::{Key, bind_params, candidate_limit, is_deterministic, looks_up};
use super::inline::{inline_expr, make_text_const};
use crate::EXTSCHEMA;
use crate::matcher::FieldSet;
use crate::model::{Context, Model};
use crate::pg::Quote;
use itertools::Itertools;
use pgrx::JsonB;
use pgrx::datum::DatumWithOid;
use pgrx::pg_sys::{self, Oid};
use pgrx::prelude::*;
use std::cell::Cell;
use std::ffi::{CString, c_int};
use std::ptr::null_mut;
use std::rc::Rc;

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

/// The decision of request `fields` in `enforce_context`, which `decision_query` selects per row,
/// by the default decision of the one field reading columns of `query`. None if the model has no
/// default decision for it, or if the query looks one value of it up, which is cheaper decided
/// as it is.
pub(super) unsafe fn decision(
    model: &Model,
    enforce_context: Context,
    fields: &[*mut pg_sys::Node],
    query: *mut pg_sys::Query,
    decision_query: &str,
) -> Option<*mut pg_sys::Node> {
    let limit = candidate_limit();
    let field = fields
        .iter()
        .positions(|&e| pg_sys::contain_var_clause(e))
        .exactly_one()
        .ok()?;
    let key = Key::new(fields[field]);
    if limit == 0 || !is_deterministic(key.expr) || looks_up(query, key.expr) {
        return None;
    }
    model.exceptions(enforce_context, field)?;
    if !has_exceptions_function() {
        return None;
    }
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

/// `select <exceptions>` of request field `field` in `enforce_context`: with the other fields as
/// $1..$n, a prefix of the field's values as $n+1 and a limit as $n+2, the named values with the
/// prefix that are not decided as those no rule names, as the keys of a jsonb object. NULL if
/// more values than the limit are named, or a rule tells the others apart.
fn exceptions_query(model: &Model, enforce_context: Context, field: usize) -> Option<String> {
    let queries = model.exceptions(enforce_context, field)?;
    let arity = model.requests[enforce_context.r].len();
    let (prefix, limit) = (arity + 1, arity + 2);
    let named_query = format!(
        "SELECT v FROM ({named_query}) named(v) WHERE pg_catalog.starts_with(v, ${prefix})",
        named_query = queries
            .named_query
            .as_deref()
            .unwrap_or("select null::text where false")
    );
    let decision_query = model.decision_query(enforce_context, FieldSet::from_iter([field]));
    let named_decision = bind_params(
        decision_query
            .strip_prefix("select ")
            .expect("a decision query selects its decision"),
        |k| (k == field + 1).then(|| "named.v".into()),
    );
    let not_varying = queries
        .varying_condition
        .as_ref()
        .map_or_else(String::new, |varying| format!("NOT ({varying}) AND "));
    Some(format!(
        "SELECT CASE WHEN {not_varying}(SELECT pg_catalog.count(*) <= ${limit} \
             FROM ({named_query} LIMIT ${limit} + 1) named)
         THEN (SELECT COALESCE(pg_catalog.jsonb_object_agg(named.v, 1), '{{}}')
               FROM (SELECT DISTINCT v FROM ({named_query}) named) named
               WHERE ({named_decision}) OPERATOR(pg_catalog.<>) ({default_decision_query})) END",
        default_decision_query = queries.default_decision_query
    ))
}

/// Which of a field's kept statements.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Kept {
    Exceptions,
    DefaultDecision,
}

/// The value that the kept statement `kept` of request field `field` selects in enforce context
/// `context` of `model`, given the other fields in `request`, `prefix` and, for the exceptions, `max`.
/// NULL if one of the other fields is.
fn select_kept<T: FromDatum + IntoDatum>(
    kept: Kept,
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
        Spi::connect(|client| {
            let statement = compiled.prepared_exceptions((enforce_context, field, kept), || {
                let query = match kept {
                    Kept::Exceptions => exceptions_query(&compiled, enforce_context, field),
                    Kept::DefaultDecision => compiled
                        .exceptions(enforce_context, field)
                        .map(|queries| queries.default_decision_query.clone()),
                }
                .expect("enforce asks only for fields with a default decision");
                let types = std::iter::repeat_n(PgBuiltInOids::TEXTOID, request.len() + 1)
                    .chain(max.map(|_| PgBuiltInOids::INT8OID))
                    .map(PgOid::BuiltIn)
                    .collect_vec();
                Ok::<_, pgrx::spi::SpiError>(Rc::new(client.prepare(&*query, &types)?.keep()))
            })?;
            let args: Vec<DatumWithOid> = request
                .iter()
                .map(|v| v.as_deref().into())
                .chain([prefix.into()])
                .chain(max.map(Into::into))
                .collect();
            let generic = pg_sys::PlanCacheMode::PLAN_CACHE_MODE_FORCE_GENERIC_PLAN as c_int;
            // Planned per request, the statement would cost more than it saves.
            unsafe {
                crate::pg::scope(&raw mut pg_sys::plan_cache_mode, generic, || {
                    client
                        .select(&*statement, Some(1), &args)?
                        .first()
                        .get_one::<T>()
                })
            }
        })
        .map_err(crate::Error::from)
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
        Kept::Exceptions,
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
        Kept::DefaultDecision,
        model,
        &context,
        field,
        &request,
        prefix,
        None,
    )
}
