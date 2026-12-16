//! Candidate values of the request field an inlined check reads per row, a semi-join reduction:
//! when few can be allowed, the check gets a qual that the field is one of them, listed from the
//! rules when the query runs, so that the planner can start from the rows they match instead of
//! checking rows until it finds them. The check still decides, unless the candidates are exactly
//! the values allowed; see `Model::compile_candidates_query`.

use super::alternatives::QualSite;
use super::inline::{conjuncts, inline_expr, reads_column};
use crate::EXTSCHEMA;
use crate::matcher::CandidateQueries;
use crate::model::{Context, Model, PreparedCount};
use crate::pg::{Quote, UnwrapOrPgError, is_node, text_const};
use itertools::Itertools;
use pgrx::datum::DatumWithOid;
use pgrx::pg_sys::{self, NodeTag};
use pgrx::prelude::*;
use pgrx::{FromDatum, GucContext, GucFlags, GucRegistry, GucSetting, Internal, JsonB, PgList};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::CStr;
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

/// `pgcasbin.candidate_limit`.
pub(super) fn candidate_limit() -> i64 {
    i64::from(CANDIDATE_LIMIT.get())
}

/// A count query and its arguments.
type Counted = (String, Vec<Option<String>>);

/// What is known while a statement is planned, however often it is rewritten.
pub(super) struct PlanTime {
    /// The parameters bound for the plan being made, if any.
    bound_params: pg_sys::ParamListInfo,
    counts: RefCell<HashMap<Counted, i64>>,
}

impl PlanTime {
    pub(super) fn new(bound_params: pg_sys::ParamListInfo) -> Self {
        PlanTime {
            bound_params,
            counts: RefCell::default(),
        }
    }
}

/// The few values of the one request field read per row that can be allowed: with them, a check
/// starts from the rows they match (see `candidates`).
pub(super) struct Candidates {
    /// That the field is one of them: `field = any(array(<candidates>))`, or with
    /// `pgcasbin.candidate_form` srf, `field in (<candidates>)`.
    pub(super) qual: *mut pg_sys::Node,
    /// That they are few, a pseudoconstant qual where only the executor can tell (see
    /// `alternatives::replace`); None when they were counted while planning, and are.
    pub(super) gating_qual: Option<*mut pg_sys::Node>,
    /// Whether they are the values allowed and no others, so that `qual` can stand for the
    /// check's decision.
    pub(super) exact: bool,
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

/// What request field `e` reads per row, under a prefix that is the same for every row
/// (`<prefix> || key`) and a cast to text (`key::text`): candidates are compared with the key
/// itself, in its own type, so that an index on it applies.
pub(super) struct Key {
    pub(super) expr: *mut pg_sys::Node,
    type_oid: pg_sys::Oid,
    pub(super) prefix: Option<*mut pg_sys::Node>,
}

impl Key {
    pub(super) unsafe fn new(e: *mut pg_sys::Node) -> Self {
        let (prefix, e) = match prefixed(e) {
            Some((prefix, rest)) => (Some(prefix), rest),
            None => (None, e),
        };
        let (expr, type_oid) = match (*e).type_ {
            NodeTag::T_CoerceViaIO => {
                let arg = (*e.cast::<pg_sys::CoerceViaIO>())
                    .arg
                    .cast::<pg_sys::Node>();
                (arg, pg_sys::exprType(arg))
            }
            _ => (e, pg_sys::TEXTOID),
        };
        Key {
            expr,
            type_oid,
            prefix,
        }
    }
}

/// The operands of `e` when it is `<prefix> || <rest>` of text with a prefix that reads no column.
unsafe fn prefixed(e: *mut pg_sys::Node) -> Option<(*mut pg_sys::Node, *mut pg_sys::Node)> {
    if !is_node(e, NodeTag::T_OpExpr) {
        return None;
    }
    let op = e.cast::<pg_sys::OpExpr>();
    let (prefix, rest) = PgList::<pg_sys::Node>::from_pg((*op).args)
        .iter_ptr()
        .collect_tuple()?;
    (pg_sys::get_opcode((*op).opno) == pg_sys::Oid::from(pg_sys::F_TEXTCAT)
        && !reads_column(prefix)
        && !pg_sys::contain_volatile_functions(prefix))
    .then_some((prefix, rest))
}

/// The values of `candidates_query` that start with `prefix`, without it.
fn without_prefix_query(candidates_query: &str, prefix: &str) -> String {
    format!(
        "SELECT pg_catalog.substr(v, pg_catalog.length({prefix}) OPERATOR(pg_catalog.+) 1) \
         FROM ({candidates_query}) candidates(v) WHERE pg_catalog.starts_with(v, {prefix})"
    )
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

/// `{key} = ANY (ARRAY(<candidates>))`, with the candidates as the key's type.
fn any_candidate_condition(key: &str, candidates_query: &str, key_type_name: &str) -> String {
    if key_type_name == "text" {
        return format!("{key} = ANY (ARRAY({candidates_query}))");
    }
    format!(
        "{key} = ANY (ARRAY(SELECT key FROM ({key_candidates_query}) candidates))",
        key_candidates_query = key_candidates_query(candidates_query, key_type_name)
    )
}

/// `{key} IN (SELECT .. FROM pgcasbin._candidates(..))`: the candidates of request field `field`
/// given the `known` others, of which the planner expects `count` rows; without `prefix`, if the
/// field has one.
#[allow(clippy::too_many_arguments)]
fn srf_candidate_condition(
    key: &str,
    key_type_name: &str,
    prefix: Option<&str>,
    model: &Model,
    enforce_context: Context,
    field: usize,
    known: &[Option<Known>],
    count: i64,
) -> String {
    let Context { r, p, e, m } = enforce_context;
    let context = [r.to_string(), p.to_string(), e.to_string(), m.to_string()]
        .into_iter()
        .map(|k| k.quote_literal())
        .join(", ");
    let candidates_from_item = |valid_for: &str| {
        format!(
            "{EXTSCHEMA}._candidates({model}, ARRAY['', {context}], {field}, {request}::jsonb, \
             {valid_for}, {count}) candidates(v)",
            model = model.name.quote_literal(),
            request = request_json(known).quote_literal(),
            valid_for = valid_for.quote_literal()
        )
    };
    let Some(prefix) = prefix else {
        return format!(
            "{key} IN (SELECT v::{key_type_name} FROM {candidates})",
            candidates = candidates_from_item(key_type_name)
        );
    };
    let keys_query = without_prefix_query(
        &format!(
            "SELECT v FROM {candidates}",
            candidates = candidates_from_item("text")
        ),
        prefix,
    );
    if key_type_name == "text" {
        format!("{key} IN ({keys_query})")
    } else {
        format!(
            "{key} IN (SELECT key FROM ({key_candidates_query}) candidates)",
            key_candidates_query = key_candidates_query(&keys_query, key_type_name)
        )
    }
}

/// The one field of request `fields` to list candidates of: the only one that reads a column and
/// is not `known`, of this query level if any does, else of an enclosing one.
unsafe fn listed_field(fields: &[*mut pg_sys::Node], known: &[Option<Known>]) -> Option<usize> {
    let unknown = known.iter().positions(Option::is_none).collect_vec();
    let here = unknown
        .iter()
        .copied()
        .filter(|&i| pg_sys::contain_var_clause(fields[i]))
        .collect_vec();
    let listed = if here.is_empty() {
        unknown
            .into_iter()
            .filter(|&i| reads_column(fields[i]))
            .collect_vec()
    } else {
        here
    };
    listed.into_iter().exactly_one().ok()
}

/// The arguments of a candidates query: each field's known value, NULL for the others.
fn query_args(known: &[Option<Known>]) -> impl Iterator<Item = Option<&str>> {
    known.iter().map(|k| match k {
        Some(Known::Value(v)) => Some(v.as_str()),
        _ => None,
    })
}

/// `sql` with each parameter $k outside quotes replaced by `replace(k)`, where that is given.
pub(super) fn bind_params(sql: &str, replace: impl Fn(usize) -> Option<String>) -> String {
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

/// The count of `count_query` for request field values `values`, run once per planned statement.
/// The model keeps its plan as `kept`, if the query is the same whatever the request.
fn count_candidates(
    plan_time: &PlanTime,
    model: &Model,
    kept: Option<PreparedCount>,
    count_query: String,
    values: &[Option<&str>],
) -> i64 {
    let counted: Counted = (
        count_query,
        values.iter().map(|v| v.map(str::to_owned)).collect(),
    );
    if let Some(&count) = plan_time.counts.borrow().get(&counted) {
        return count;
    }
    let count = crate::pg::privileged(|| {
        Spi::connect(|client| {
            let prepare = || {
                let types = vec![PgOid::BuiltIn(PgBuiltInOids::TEXTOID); values.len()];
                Ok::<_, pgrx::spi::SpiError>(Rc::new(client.prepare(&*counted.0, &types)?.keep()))
            };
            let statement = match kept {
                Some(kept) => model.prepared_count(kept, prepare)?,
                None => prepare()?,
            };
            let args: Vec<DatumWithOid> = values.iter().map(|&v| v.into()).collect();
            client
                .select(&*statement, Some(1), &args)?
                .first()
                .get_one::<i64>()
        })
    })
    .unwrap_or_pg_error()
    .unwrap_or_default();
    plan_time.counts.borrow_mut().insert(counted, count);
    count
}

impl Candidates {
    /// The candidates of the one field of request `fields` that varies per row, if at most
    /// `pgcasbin.candidate_limit` of them can be allowed. They are counted while planning when the
    /// other fields are known then; otherwise `at_run_time` allows leaving that to the query, as
    /// `gating_qual`.
    pub(super) unsafe fn new(
        model: &Model,
        enforce_context: Context,
        fields: &[*mut pg_sys::Node],
        queries: &[*mut pg_sys::Query],
        plan_time: &PlanTime,
        at_run_time: bool,
    ) -> Option<Self> {
        let limit = candidate_limit();
        if limit == 0 || !pg_sys::ActiveSnapshotSet() {
            return None;
        }
        let known: Vec<Option<Known>> = fields
            .iter()
            .map(|&e| known_value(e, queries, plan_time, limit))
            .collect();
        let field = listed_field(fields, &known)?;
        let key = Key::new(fields[field]);
        if queries
            .last()
            .is_some_and(|&query| looks_up(query, key.expr))
        {
            return None;
        }
        // Whether values outside the candidates may be allowed is decided when the query runs.
        let open = model
            .candidates(enforce_context, field)?
            .open_condition
            .is_some();
        let at_plan_time = !open
            && known
                .iter()
                .enumerate()
                .all(|(i, k)| i == field || k.is_some());
        if !at_plan_time && !at_run_time {
            return None;
        }
        // Values are parameters either way, so only the sets change the queries.
        let queries = candidate_queries(model, enforce_context, field, &known)?;
        let candidates_query = &queries.list_query;
        let key_type_name = CStr::from_ptr(pg_sys::format_type_be(key.type_oid)).to_string_lossy();
        let key_param = format!("${n}", n = fields.len() + 1);
        let prefix_param = key.prefix.map(|_| format!("${n}", n = fields.len() + 2));
        let keys_query = match &prefix_param {
            Some(prefix) => Cow::Owned(without_prefix_query(candidates_query, prefix)),
            None => Cow::Borrowed(candidates_query.as_str()),
        };
        let any_candidate_condition =
            any_candidate_condition(&key_param, &keys_query, &key_type_name);
        let over_limit = limit + 1;
        let (gating_qual, qual) = if at_plan_time {
            let count_query =
                format!("SELECT count(*) FROM ({candidates_query} LIMIT {over_limit}) candidates");
            // Sets are written into the query, which then is of this request alone.
            let kept = known
                .iter()
                .all(|k| !matches!(k, Some(Known::Set(_))))
                .then_some((enforce_context, field, limit));
            let count = count_candidates(
                plan_time,
                model,
                kept,
                count_query,
                &query_args(&known).collect_vec(),
            );
            if count > limit {
                return None;
            }
            let qual = match CANDIDATE_FORM.get() {
                CandidateForm::Array => any_candidate_condition,
                CandidateForm::Srf => srf_candidate_condition(
                    &key_param,
                    &key_type_name,
                    prefix_param.as_deref(),
                    model,
                    enforce_context,
                    field,
                    &known,
                    count,
                ),
            };
            (None, qual)
        } else {
            let few_condition = format!(
                "(SELECT count(*) <= {limit} FROM ({candidates_query} LIMIT {over_limit}) candidates)"
            );
            let gating_qual = match &queries.open_condition {
                Some(open) => format!("(NOT ({open}) AND {few_condition})"),
                None => few_condition,
            };
            (Some(gating_qual), any_candidate_condition)
        };
        let types = std::iter::repeat_n(pg_sys::TEXTOID, fields.len())
            .chain([key.type_oid])
            .chain(key.prefix.map(|_| pg_sys::TEXTOID))
            .collect_vec();
        let elements = fields
            .iter()
            .copied()
            .chain([key.expr])
            .chain(key.prefix)
            .collect_vec();
        let inline_qual = |qual: &str| inline_expr(&format!("SELECT {qual}"), &types, &elements);
        Some(Candidates {
            gating_qual: gating_qual.as_deref().map(inline_qual),
            qual: inline_qual(&qual),
            exact: queries.exact && is_deterministic(key.expr),
        })
    }
}

/// Whether a top-level qual of `query` equates `key` with a value that is the same for every row:
/// the query then starts from the rows of that key, and candidates would cost it more than they
/// save.
pub(super) unsafe fn looks_up(query: *mut pg_sys::Query, key: *mut pg_sys::Node) -> bool {
    let is_key = |e: *mut pg_sys::Node| pg_sys::equal(e.cast(), key.cast());
    let is_value =
        |e: *mut pg_sys::Node| !reads_column(e) && !pg_sys::contain_volatile_functions(e);
    QualSite::all(query)
        .into_iter()
        .flat_map(|site| conjuncts(*site.qual_mut(query), None))
        .filter(|&qual| is_node(qual, NodeTag::T_OpExpr))
        .any(|qual| {
            let op = qual.cast::<pg_sys::OpExpr>();
            let args = PgList::<pg_sys::Node>::from_pg((*op).args);
            let Some((left, right)) = args.iter_ptr().collect_tuple() else {
                return false;
            };
            pg_sys::op_mergejoinable((*op).opno, pg_sys::exprType(left))
                && ((is_key(left) && is_value(right)) || (is_value(left) && is_key(right)))
        })
}

/// Whether equality on `key` is that of the check: not by a nondeterministic collation, which may
/// equate it with other values.
pub(super) unsafe fn is_deterministic(key: *mut pg_sys::Node) -> bool {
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
    plan_time: &PlanTime,
    limit: i64,
) -> Option<Known> {
    match (*e).type_ {
        NodeTag::T_Var => {
            let values = column_values(e.cast(), queries)?;
            (values.len() as i64 <= limit).then_some(Known::Set(values))
        }
        _ => known_text(e, plan_time.bound_params).map(Known::Value),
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
        .map(|c| is_node(c, NodeTag::T_Const).then(|| text_const(c)))
        .collect::<Option<Vec<Option<String>>>>()
        .map(|values| values.into_iter().flatten().collect())
}

/// The value of request field `e` when known at planning: a text constant, or one of `params`
/// bound as a constant for this plan.
unsafe fn known_text(e: *mut pg_sys::Node, params: pg_sys::ParamListInfo) -> Option<String> {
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
        let compiled =
            Model::cached(model)?.ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
        let names: Vec<&str> = context.iter().map(String::as_str).collect();
        let [context, r, p, e, m] = names[..] else {
            panic!("context lists context, r, p, e and m");
        };
        let enforce_context = compiled.context(context, [r, p, e, m])?;
        let field = usize::try_from(field).expect("a field index");
        let queries = candidate_queries(&compiled, enforce_context, field, &known)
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
            let args: Vec<DatumWithOid> = query_args(&known).map(Into::into).collect();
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
