//! Candidate values of the request field an inlined check reads per row: when few can be allowed,
//! the check is inlined with a condition that the field is one of them, listed from the rules when
//! the query runs, so that the planner can start from the rows they match instead of checking rows
//! until it finds them. The check still decides, unless the candidates are exactly the values
//! allowed; see `Model::compile_candidates_query`.

use super::copies::{Gate, is_plain_select};
use super::inline::inline_expr;
use crate::EXTSCHEMA;
use crate::matcher::CandidateQueries;
use crate::model::{Context, Model};
use crate::pg::{Quote, UnwrapOrPgError, is_node};
use itertools::Itertools;
use pgrx::datum::DatumWithOid;
use pgrx::pg_sys::{self, NodeTag};
use pgrx::prelude::*;
use pgrx::{FromDatum, GucContext, GucFlags, GucRegistry, GucSetting, Internal, JsonB, PgList};
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::ffi::{CStr, c_void};
use std::ptr::null_mut;
use std::rc::Rc;

/// `pgcasbin.candidate_limit`: the most candidate values an inlined check lists.
static CANDIDATE_LIMIT: GucSetting<i32> = GucSetting::<i32>::new(1000);

/// `pgcasbin.candidate_form`: how an inlined check lists candidate values.
#[derive(Clone, Copy, PartialEq, pgrx::PostgresGucEnum)]
enum CandidateForm {
    /// `field = any(array(<values>))`, which index scans and pg_search take as a key filter;
    /// the planner assumes 10 values.
    #[name = c"array"]
    Array,
    /// `field in (select from pgcasbin._candidates(...))`, whose row count the planner knows.
    #[name = c"srf"]
    Srf,
}

static CANDIDATE_FORM: GucSetting<CandidateForm> =
    GucSetting::<CandidateForm>::new(CandidateForm::Array);

pub(super) fn register_gucs() {
    GucRegistry::define_int_guc(
        c"pgcasbin.candidate_limit",
        c"Values of a per-row request field that an inlined enforce lists, at most.",
        c"When one request field varies per row and the others are known when planning, and at most this many values of it can be allowed, enforce is inlined with a condition that the field is one of them, so the planner can start from the rows they match. 0 disables it.",
        &CANDIDATE_LIMIT,
        0,
        i32::MAX,
        GucContext::Userset,
        GucFlags::default(),
    );
    GucRegistry::define_enum_guc(
        c"pgcasbin.candidate_form",
        c"How an inlined enforce lists the values of a per-row request field: array or srf.",
        c"array compares the field with an array, which index scans and pg_search use as a key filter, but whose length the planner guesses as 10. srf joins pgcasbin._candidates(), whose row count the planner knows.",
        &CANDIDATE_FORM,
        GucContext::Userset,
        GucFlags::default(),
    );
}

thread_local! {
    /// The parameters bound for the plan being made, if any.
    static BOUND_PARAMS: Cell<pg_sys::ParamListInfo> = const { Cell::new(null_mut()) };
}

/// A count query, its arguments and its result.
type Counted = (String, Vec<Option<String>>, i64);

thread_local! {
    /// The candidates counted for the statement being planned, by count query and arguments.
    static COUNTS: RefCell<Vec<Counted>> = const { RefCell::new(vec![]) };
}

/// Starts planning a statement, which counts candidates once however often it is rewritten.
pub(super) fn forget_counts() {
    COUNTS.with_borrow_mut(Vec::clear);
}

/// Runs `f` with `params` as the parameters bound for the plan being made.
pub(super) fn with_bound_params<R>(params: pg_sys::ParamListInfo, f: impl FnOnce() -> R) -> R {
    // SAFETY: a thread-local of this backend's thread, valid for the thread's lifetime.
    unsafe { crate::pg::scope(BOUND_PARAMS.with(Cell::as_ptr), params, f) }
}

/// What an inlined check gets to start from the few rows it can match (see `filter`).
pub(super) enum Listing {
    /// A condition to add to the check, decided when planning; `exact` when it holds for the
    /// rows the check allows and no others, so that it can stand for the check.
    Filter {
        condition: *mut pg_sys::Node,
        exact: bool,
    },
    /// `few` and `member` for two copies of the check's query, starting from the candidates or
    /// not, of which only one runs, decided when the query runs (see `gate` and `copies::duplicate`).
    Gate(Gate),
}

/// A request field whose value the planner knows: one value, or one of a few.
#[derive(Clone, Debug, PartialEq)]
enum Known {
    Value(String),
    Set(Vec<String>),
}

/// The queries listing the candidates of request field `field` in `enforce_context` (see
/// `Model::candidates`), given the other fields: a value is parameter $i+1, a set is unnested and
/// joined. None if they cannot be listed.
fn candidate_queries(
    model: &Model,
    enforce_context: Context,
    field: usize,
    known: &[Option<Known>],
) -> Option<Rc<CandidateQueries>> {
    let queries = model.candidates(enforce_context, field)?;
    let sets: Vec<(usize, &[String])> = known
        .iter()
        .enumerate()
        .filter_map(|(i, k)| match k {
            Some(Known::Set(values)) => Some((i, values.as_slice())),
            _ => None,
        })
        .collect();
    if sets.is_empty() {
        return Some(queries);
    }
    let bind = |sql: &str| {
        bind_params(sql, |k| {
            sets.iter()
                .any(|(i, _)| i + 1 == k)
                .then(|| format!("known{i}.v", i = k - 1))
        })
    };
    let known_from_clause = sets
        .iter()
        .map(|(i, values)| {
            format!(
                "unnest(ARRAY[{values}]::text[]) known{i}(v)",
                values = values.iter().map(|v| v.quote_literal()).join(", ")
            )
        })
        .join(" CROSS JOIN ");
    Some(Rc::new(CandidateQueries {
        list_query: format!(
            "SELECT candidates.* FROM {known_from_clause} CROSS JOIN LATERAL ({body}) candidates",
            body = bind(&queries.list_query)
        ),
        open_condition: queries.open_condition.as_ref().map(|open| {
            format!(
                "EXISTS (SELECT FROM {known_from_clause} WHERE {open})",
                open = bind(open)
            )
        }),
        // The candidates of all the values, of which a row has one.
        exact: false,
    }))
}

/// The expression to compare candidates with for request field `e`, and its type: a field cast to
/// text, such as an integer key, is compared in its own type, so that an index on it applies.
unsafe fn typed_key(e: *mut pg_sys::Node) -> (*mut pg_sys::Node, pg_sys::Oid) {
    match (*e).type_ {
        NodeTag::T_CoerceViaIO => {
            let arg = (*e.cast::<pg_sys::CoerceViaIO>())
                .arg
                .cast::<pg_sys::Node>();
            (arg, pg_sys::exprType(arg))
        }
        _ => (e, pg_sys::TEXTOID),
    }
}

/// The candidates of `candidates_query` that a key of type `type_name` cast to text can equal,
/// those a value of the type is written as: `v`, and `key`, as that type.
fn key_candidates_query(candidates_query: &str, type_name: &str) -> String {
    // The values are cast once those not of the type are gone.
    format!(
        "SELECT v, key FROM (SELECT v, v::{type_name} AS key FROM ({candidates_query}) candidates(v) \
         WHERE pg_catalog.pg_input_is_valid(v, {type_literal}) OFFSET 0) valid \
         WHERE key::text OPERATOR(pg_catalog.=) v",
        type_literal = type_name.quote_literal()
    )
}

/// `{key} = ANY (ARRAY(<candidates>))`, with the candidates as `key_type`.
unsafe fn any_candidate_condition(
    key: &str,
    candidates_query: &str,
    key_type: pg_sys::Oid,
) -> String {
    if key_type == pg_sys::TEXTOID {
        return format!("{key} = ANY (ARRAY({candidates_query}))");
    }
    let key_type_name = CStr::from_ptr(pg_sys::format_type_be(key_type)).to_string_lossy();
    format!(
        "{key} = ANY (ARRAY(SELECT key FROM ({key_candidates_query}) candidates))",
        key_candidates_query = key_candidates_query(candidates_query, &key_type_name)
    )
}

/// `sql` with each parameter $k outside quotes replaced by `replace(k)`, where that is given.
fn bind_params(sql: &str, replace: impl Fn(usize) -> Option<String>) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut quote = None;
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (None, '\'' | '"') => quote = Some(c),
            (Some(open_quote), _) if open_quote == c => quote = None,
            (None, '$') if chars.peek().is_some_and(char::is_ascii_digit) => {
                let mut digits = String::new();
                while let Some(d) = chars.next_if(char::is_ascii_digit) {
                    digits.push(d);
                }
                let replaced = replace(digits.parse().expect("digits"));
                out.push_str(&replaced.unwrap_or_else(|| format!("${digits}")));
                continue;
            }
            _ => {}
        }
        out.push(c);
    }
    out
}

/// How the check of request `fields` starts from the few rows it can match: a condition that the
/// one field varying per row is a candidate, when the others are known when planning and few
/// values can be allowed, or else a gate deciding that when the query runs (see `gate`).
pub(super) unsafe fn filter(
    model: &Model,
    enforce_context: Context,
    fields: &[*mut pg_sys::Node],
    queries: &[*mut pg_sys::Query],
    top_level: bool,
) -> Option<Listing> {
    let limit = i64::from(CANDIDATE_LIMIT.get());
    if limit == 0 || !pg_sys::ActiveSnapshotSet() {
        return None;
    }
    let known: Vec<Option<Known>> = fields
        .iter()
        .map(|&e| known_value(e, queries, limit))
        .collect();
    let unknown = |varies: &dyn Fn(*mut pg_sys::Node) -> bool| -> Vec<usize> {
        known
            .iter()
            .zip(fields)
            .positions(|(k, &e)| k.is_none() && varies(e))
            .collect()
    };
    let here = unknown(&|e| pg_sys::contain_var_clause(e));
    let listed = if here.is_empty() {
        unknown(&|e| has_var(e, null_mut()))
    } else {
        here
    };
    let [field] = listed[..] else {
        return None;
    };
    // Whether values outside the candidates may be allowed is decided when the query runs.
    let open = model
        .candidates(enforce_context, field)?
        .open_condition
        .is_some();
    if open
        || known
            .iter()
            .enumerate()
            .any(|(i, k)| i != field && k.is_none())
    {
        let query = *queries.last()?;
        return top_level
            .then(|| gate(model, enforce_context, fields, field, &known, query, limit))
            .flatten()
            .map(Listing::Gate);
    }
    let queries = candidate_queries(model, enforce_context, field, &known)?;
    let candidates_query = &queries.list_query;
    let values: Vec<Option<&str>> = known
        .iter()
        .map(|k| match k {
            Some(Known::Value(v)) => Some(v.as_str()),
            _ => None,
        })
        .collect();
    let count_query = format!(
        "SELECT count(*) FROM ({candidates_query} LIMIT {over_limit}) candidates",
        over_limit = limit + 1
    );
    let counted = COUNTS.with_borrow(|counts| {
        counts
            .iter()
            .find(|(query, args, _)| {
                *query == count_query
                    && args.iter().map(Option::as_deref).eq(values.iter().copied())
            })
            .map(|&(_, _, count)| count)
    });
    let count = counted.unwrap_or_else(|| {
        let count = crate::pg::privileged(|| {
            Spi::connect(|client| {
                let args: Vec<_> = values.iter().map(|&v| v.into()).collect();
                client
                    .select(&count_query, Some(1), &args)?
                    .first()
                    .get_one::<i64>()
            })
        })
        .unwrap_or_pg_error()
        .unwrap_or_default();
        let args = values.iter().map(|v| v.map(str::to_owned)).collect();
        COUNTS.with_borrow_mut(|counts| counts.push((count_query, args, count)));
        count
    });
    if count > limit {
        return None;
    }
    let (column, type_oid) = typed_key(fields[field]);
    let n = fields.len() + 1;
    let filter_query = match CANDIDATE_FORM.get() {
        CandidateForm::Array => format!(
            "SELECT {condition}",
            condition = any_candidate_condition(&format!("${n}"), candidates_query, type_oid)
        ),
        CandidateForm::Srf => {
            let key_type_name = CStr::from_ptr(pg_sys::format_type_be(type_oid)).to_string_lossy();
            let context = [
                enforce_context.r.to_string(),
                enforce_context.p.to_string(),
                enforce_context.e.to_string(),
                enforce_context.m.to_string(),
            ]
            .into_iter()
            .map(|k| k.quote_literal())
            .join(", ");
            format!(
                "SELECT ${n} IN (SELECT v::{key_type_name} FROM {EXTSCHEMA}._candidates({model}, ARRAY['', {context}], \
                 {field}, {request}::jsonb, {type_name}, {count}) candidates(v))",
                model = model.name.quote_literal(),
                request = request_json(&known).quote_literal(),
                type_name = key_type_name.quote_literal()
            )
        }
    };
    let types = std::iter::repeat_n(pg_sys::TEXTOID, fields.len())
        .chain([type_oid])
        .collect_vec();
    let elements = fields.iter().copied().chain([column]).collect_vec();
    Some(Listing::Filter {
        condition: inline_expr(&filter_query, &types, &elements),
        exact: queries.exact && is_deterministic(column),
    })
}

/// When some request fields are known only when the query runs: `few`, whether at most `limit`
/// candidates can be allowed, and `member`, whether the field is one, for two copies of the
/// check's plain SELECT `query` of which only one runs (see `copies::duplicate`).
unsafe fn gate(
    model: &Model,
    enforce_context: Context,
    fields: &[*mut pg_sys::Node],
    field: usize,
    known: &[Option<Known>],
    query: *mut pg_sys::Query,
    limit: i64,
) -> Option<Gate> {
    if !is_plain_select(query) {
        return None;
    }
    let (key, key_type) = typed_key(fields[field]);
    // Values are parameters either way, so only the sets change the queries.
    let queries = candidate_queries(model, enforce_context, field, known)?;
    let candidates_query = &queries.list_query;
    let n = fields.len();
    let member_condition = any_candidate_condition(
        &format!("${param}", param = n + 1),
        candidates_query,
        key_type,
    );
    let few_condition = format!(
        "(SELECT count(*) <= {limit} FROM ({candidates_query} LIMIT {over_limit}) candidates)",
        over_limit = limit + 1
    );
    let few_condition = match &queries.open_condition {
        Some(open) => format!("(NOT ({open}) AND {few_condition})"),
        None => few_condition,
    };
    let types = std::iter::repeat_n(pg_sys::TEXTOID, n)
        .chain([key_type])
        .collect_vec();
    let elements = fields.iter().copied().chain([key]).collect_vec();
    Some(Gate {
        few: inline_expr(&format!("SELECT {few_condition}"), &types, &elements),
        member: inline_expr(&format!("SELECT {member_condition}"), &types, &elements),
        exact: queries.exact && is_deterministic(key),
    })
}

/// Whether equality on `key` is that of the check: not by a nondeterministic collation, which may
/// equate it with other values.
unsafe fn is_deterministic(key: *mut pg_sys::Node) -> bool {
    let collation = pg_sys::exprCollation(key);
    collation == pg_sys::InvalidOid || pg_sys::get_collation_isdeterministic(collation)
}

/// `known` as pgcasbin._candidates takes it: a value, an array for a set, null otherwise.
fn request_json(known: &[Option<Known>]) -> String {
    let fields: Vec<serde_json::Value> = known
        .iter()
        .map(|k| match k {
            Some(Known::Value(v)) => v.as_str().into(),
            Some(Known::Set(vs)) => vs.as_slice().into(),
            None => serde_json::Value::Null,
        })
        .collect();
    serde_json::Value::from(fields).to_string()
}

/// The fields `request_json` wrote.
fn request_from_json(request: JsonB) -> Vec<Option<Known>> {
    let serde_json::Value::Array(fields) = request.0 else {
        return vec![];
    };
    fields
        .into_iter()
        .map(|f| match f {
            serde_json::Value::String(v) => Some(Known::Value(v)),
            serde_json::Value::Array(values) => Some(Known::Set(
                values
                    .into_iter()
                    .filter_map(|v| match v {
                        serde_json::Value::String(v) => Some(v),
                        _ => None,
                    })
                    .collect(),
            )),
            _ => None,
        })
        .collect()
}

/// What the planner knows of request field `e`: a text constant, a parameter bound as a constant
/// for this plan, or a column of `unnest` over constants or of a VALUES list of constants, with
/// at most `limit` values.
// TODO: evaluate expressions reading no column and calling no volatile function, such as
// current_setting(..), to decide when planning rather than count candidates on every run.
unsafe fn known_value(
    e: *mut pg_sys::Node,
    queries: &[*mut pg_sys::Query],
    limit: i64,
) -> Option<Known> {
    match (*e).type_ {
        NodeTag::T_Var => {
            let values = column_values(e.cast(), queries)?;
            (values.len() as i64 <= limit).then_some(Known::Set(values))
        }
        _ => known_text(e).map(Known::Value),
    }
}

/// The non-NULL text values of `var` when it is a column of `unnest(<constant array>)` or of a
/// VALUES list of constants, possibly through subqueries.
unsafe fn column_values(
    var: *mut pg_sys::Var,
    queries: &[*mut pg_sys::Query],
) -> Option<Vec<String>> {
    if (*var).vartype != pg_sys::TEXTOID {
        return None;
    }
    let query = *queries.iter().rev().nth((*var).varlevelsup as usize)?;
    let rte = PgList::<pg_sys::RangeTblEntry>::from_pg((*query).rtable)
        .get_ptr((*var).varno as usize - 1)?;
    let column = (*var).varattno as usize;
    let consts: Vec<*mut pg_sys::Node> = match (*rte).rtekind {
        pg_sys::RTEKind::RTE_FUNCTION if column == 1 => {
            let functions = PgList::<pg_sys::RangeTblFunction>::from_pg((*rte).functions);
            let f = functions.iter_ptr().exactly_one().ok()?;
            let call = (*f).funcexpr;
            if !is_node(call, NodeTag::T_FuncExpr)
                || (*call.cast::<pg_sys::FuncExpr>()).funcid
                    != pg_sys::Oid::from(pg_sys::F_UNNEST_ANYARRAY)
            {
                return None;
            }
            let arg = PgList::<pg_sys::Node>::from_pg((*call.cast::<pg_sys::FuncExpr>()).args)
                .get_ptr(0)?;
            match (*arg).type_ {
                NodeTag::T_Const => {
                    let c = arg.cast::<pg_sys::Const>();
                    if (*c).consttype != pg_sys::TEXTARRAYOID {
                        return None;
                    }
                    let values =
                        Vec::<Option<String>>::from_datum((*c).constvalue, (*c).constisnull)?;
                    return Some(values.into_iter().flatten().collect());
                }
                NodeTag::T_ArrayExpr => {
                    PgList::<pg_sys::Node>::from_pg((*arg.cast::<pg_sys::ArrayExpr>()).elements)
                        .iter_ptr()
                        .collect()
                }
                _ => return None,
            }
        }
        // `FROM (VALUES ...) v`: the subquery's output column; its values are at most those of
        // its source.
        pg_sys::RTEKind::RTE_SUBQUERY => {
            let subquery = (*rte).subquery;
            let entry = PgList::<pg_sys::TargetEntry>::from_pg((*subquery).targetList)
                .get_ptr(column - 1)?;
            let expr = (*entry).expr.cast::<pg_sys::Node>();
            if !is_node(expr, NodeTag::T_Var) || (*expr.cast::<pg_sys::Var>()).varlevelsup != 0 {
                return None;
            }
            return column_values(expr.cast(), &[subquery]);
        }
        pg_sys::RTEKind::RTE_VALUES => PgList::<pg_sys::List>::from_pg((*rte).values_lists)
            .iter_ptr()
            .map(|row| PgList::<pg_sys::Node>::from_pg(row).get_ptr(column - 1))
            .collect::<Option<_>>()?,
        _ => return None,
    };
    consts
        .into_iter()
        .map(|c| is_node(c, NodeTag::T_Const).then(|| known_text(c)))
        .collect::<Option<Vec<Option<String>>>>()
        .map(|values| values.into_iter().flatten().collect())
}

/// Whether `node` reads a column of any query level.
unsafe extern "C-unwind" fn has_var(node: *mut pg_sys::Node, context: *mut c_void) -> bool {
    node.as_ref().is_some_and(|n| match n.type_ {
        NodeTag::T_Var | NodeTag::T_Query => true,
        _ => pg_sys::expression_tree_walker_impl(node, Some(has_var), context),
    })
}

/// The value of request field `e` when known at planning: a text constant, or a parameter bound
/// as a constant for this plan.
unsafe fn known_text(e: *mut pg_sys::Node) -> Option<String> {
    let (value, isnull) = match (*e).type_ {
        NodeTag::T_Const => {
            let c = e.cast::<pg_sys::Const>();
            if (*c).consttype != pg_sys::TEXTOID {
                return None;
            }
            ((*c).constvalue, (*c).constisnull)
        }
        NodeTag::T_Param => {
            let p = e.cast::<pg_sys::Param>();
            let params = BOUND_PARAMS.get();
            if (*p).paramkind != pg_sys::ParamKind::PARAM_EXTERN
                || params.is_null()
                || !(1..=(*params).numParams).contains(&(*p).paramid)
            {
                return None;
            }
            let mut workspace = pg_sys::ParamExternData::default();
            let param = match (*params).paramFetch {
                Some(fetch) => fetch(params, (*p).paramid, false, &mut workspace),
                None => (*params).params.as_mut_ptr().add((*p).paramid as usize - 1),
            };
            if param.is_null()
                || (*param).ptype != pg_sys::TEXTOID
                || u32::from((*param).pflags) & pg_sys::PARAM_FLAG_CONST == 0
            {
                return None;
            }
            ((*param).value, (*param).isnull)
        }
        _ => return None,
    };
    String::from_datum(value, isnull)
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
/// for one of a few values. With `valid_for` other than 'text', only those a value of that type
/// is written as.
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
    let known = request_from_json(request);
    let values = crate::pg::privileged(|| {
        let c =
            Model::cached(model)?.ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
        let names: Vec<&str> = context.iter().map(String::as_str).collect();
        let [context, r, p, e, m] = names[..] else {
            panic!("context lists context, r, p, e and m");
        };
        let enforce_context = c.context(context, [r, p, e, m])?;
        let field = usize::try_from(field).expect("a field index");
        let queries = candidate_queries(&c, enforce_context, field, &known)
            .expect("enforce lists only fields it can list");
        let candidates_query = queries.list_query.as_str();
        let candidates_query = if valid_for == "text" {
            Cow::Borrowed(candidates_query)
        } else {
            Cow::Owned(format!(
                "SELECT v FROM ({key_candidates_query}) candidates",
                key_candidates_query = key_candidates_query(candidates_query, valid_for)
            ))
        };
        Spi::connect(|client| {
            let args: Vec<DatumWithOid> = known
                .iter()
                .map(|k| match k {
                    Some(Known::Value(v)) => Some(v.as_str()).into(),
                    _ => None::<&str>.into(),
                })
                .collect();
            client
                .select(&*candidates_query, None, &args)?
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

/// The arguments of pgcasbin._candidates(), by position.
#[derive(Clone, Copy)]
enum CandidatesArg {
    Estimate = 5,
}

/// Sets the rows of a SupportRequestRows for a pgcasbin._candidates call to its constant
/// `estimate` argument; returns the request if it did.
unsafe fn set_candidate_rows(node: *mut pg_sys::Node) -> Option<*mut pg_sys::Node> {
    if (*node).type_ != pg_sys::NodeTag::T_SupportRequestRows {
        return None;
    }
    let request = node.cast::<pg_sys::SupportRequestRows>();
    let call = (*request).node;
    if (*call).type_ != pg_sys::NodeTag::T_FuncExpr {
        return None;
    }
    let args = PgList::<pg_sys::Node>::from_pg((*call.cast::<pg_sys::FuncExpr>()).args);
    let estimate = args
        .get_ptr(CandidatesArg::Estimate as usize)
        .filter(|a| (**a).type_ == pg_sys::NodeTag::T_Const)?
        .cast::<pg_sys::Const>();
    (*request).rows = i64::from_datum((*estimate).constvalue, (*estimate).constisnull)? as f64;
    Some(node)
}

#[cfg(test)]
mod tests {
    use super::bind_params;

    #[test]
    fn binds_parameters_outside_quotes() {
        let sql = "select c.member from x where c.role = $1 and p.v2 = '$1' and \"$1\" = $12";
        assert_eq!(
            bind_params(sql, |k| (k == 1).then(|| "known0.v".to_owned())),
            "select c.member from x where c.role = known0.v and p.v2 = '$1' and \"$1\" = $12"
        );
    }
}
