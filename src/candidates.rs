//! Candidate values of the request field an inlined check reads per row: when few can be allowed,
//! the check is inlined with a condition that the field is one of them, listed from the rules when
//! the query runs, so that the planner can start from the rows they match instead of checking rows
//! until it finds them. The check still decides; see `Model::compile_candidates_sql`.

use crate::EXTSCHEMA;
use crate::model::{Context, Model, key};
use crate::pg::{Quote, UnwrapOrPgError, is_node};
use crate::rewrite::{Substitution, check_as_owner, parse_select, substitute};
use itertools::Itertools;
use pgrx::pg_sys::{self, NodeTag};
use pgrx::prelude::*;
use pgrx::{FromDatum, GucContext, GucFlags, GucRegistry, GucSetting, JsonB, PgList};
use std::cell::Cell;
use std::ffi::{CStr, c_void};
use std::ptr::null_mut;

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

pub fn register_gucs() {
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

/// Runs `f` with `params` as the parameters bound for the plan being made.
pub fn with_bound_params<R>(params: pg_sys::ParamListInfo, f: impl FnOnce() -> R) -> R {
    let outer = BOUND_PARAMS.replace(params);
    let r = f();
    BOUND_PARAMS.set(outer);
    r
}

/// A request field whose value the planner knows: one value, or one of a few.
#[derive(Clone, Debug, PartialEq)]
pub enum Known {
    Value(String),
    Set(Vec<String>),
}

/// The query listing the candidates of request field `field` in context `ctx` (see
/// `Model::candidates`), given the other fields: a value is parameter $i+1, a set is unnested and
/// joined. None if they cannot be listed.
pub fn listed_sql(
    model: &Model,
    ctx: Context,
    field: usize,
    known: &[Option<Known>],
) -> Option<String> {
    let sql = model.candidates(ctx, field)?;
    let sets: Vec<(usize, &[String])> = known
        .iter()
        .enumerate()
        .filter_map(|(i, k)| match k {
            Some(Known::Set(values)) => Some((i, values.as_slice())),
            _ => None,
        })
        .collect();
    if sets.is_empty() {
        return Some(sql.to_string());
    }
    let body = bind_params(&sql, |k| {
        sets.iter()
            .any(|(i, _)| i + 1 == k)
            .then(|| format!("known{}.v", k - 1))
    });
    let known = sets
        .iter()
        .map(|(i, values)| {
            format!(
                "unnest(ARRAY[{}]::text[]) known{i}(v)",
                values.iter().map(|v| v.quoted()).join(", ")
            )
        })
        .join(" CROSS JOIN ");
    Some(format!(
        "SELECT candidates.* FROM {known} CROSS JOIN LATERAL ({body}) candidates"
    ))
}

/// `sql` with each parameter $k outside quotes replaced by `replace(k)`, where that is given.
fn bind_params(sql: &str, replace: impl Fn(usize) -> Option<String>) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut quote = None;
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), _) if q == c => quote = None,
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

/// The condition `field = any(array(<candidates>))` for the request field to list, when the
/// others are known when planning and at most `pgcasbin.candidate_limit` values can be allowed.
/// The listed field is the one varying per row of this query (the last of `queries`), or if none
/// does, per row of an enclosing one: there the condition on it moves to that query once the
/// planner pulls this one up.
pub unsafe fn filter(
    model: &Model,
    ctx: Context,
    fields: &[*mut pg_sys::Node],
    queries: &[*mut pg_sys::Query],
) -> Option<*mut pg_sys::Node> {
    let limit = i64::from(CANDIDATE_LIMIT.get());
    if limit == 0 || !pg_sys::ActiveSnapshotSet() {
        return None;
    }
    let known: Vec<Option<Known>> = fields
        .iter()
        .map(|&e| known_value(e, queries, limit))
        .collect();
    let unknown = |varies: &dyn Fn(*mut pg_sys::Node) -> bool| -> Vec<usize> {
        (0..fields.len())
            .filter(|&i| known[i].is_none() && varies(fields[i]))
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
    if (0..fields.len()).any(|i| i != field && known[i].is_none()) {
        return None;
    }
    let sql = listed_sql(model, ctx, field, &known)?;
    let values: Vec<Option<&str>> = known
        .iter()
        .map(|k| match k {
            Some(Known::Value(v)) => Some(v.as_str()),
            _ => None,
        })
        .collect();
    let count = crate::pg::privileged(|| {
        Spi::connect(|client| {
            let args: Vec<_> = values.iter().map(|&v| v.into()).collect();
            client
                .select(
                    &format!(
                        "SELECT count(*) FROM ({sql} LIMIT {}) candidates",
                        limit + 1
                    ),
                    Some(1),
                    &args,
                )?
                .first()
                .get_one::<i64>()
        })
    })
    .unwrap_or_pg_error()
    .unwrap_or_default();
    if count > limit {
        return None;
    }
    // A field cast to text, such as an integer key, is compared in its own type, so that an index
    // or an index-aware scan on it applies; values not of that type cannot match it.
    let target = fields[field];
    let (column, type_oid) = match (*target).type_ {
        NodeTag::T_CoerceViaIO => {
            let arg = (*target.cast::<pg_sys::CoerceViaIO>())
                .arg
                .cast::<pg_sys::Node>();
            (arg, pg_sys::exprType(arg))
        }
        _ => (target, pg_sys::TEXTOID),
    };
    let n = fields.len() + 1;
    let t = CStr::from_ptr(pg_sys::format_type_be(type_oid)).to_string_lossy();
    let filter = match (CANDIDATE_FORM.get(), type_oid == pg_sys::TEXTOID) {
        (CandidateForm::Array, true) => format!("SELECT ${n} = ANY (ARRAY({sql}))"),
        (CandidateForm::Array, false) => format!(
            "SELECT ${n} = ANY (ARRAY(SELECT v::{t} FROM ({sql}) candidates(v) \
             WHERE pg_catalog.pg_input_is_valid(v, {})))",
            t.quoted()
        ),
        (CandidateForm::Srf, _) => {
            let context = [("r", ctx.r), ("p", ctx.p), ("e", ctx.e), ("m", ctx.m)]
                .into_iter()
                .map(|(sec, i)| key(sec, i).quoted())
                .join(", ");
            format!(
                "SELECT ${n} IN (SELECT v::{t} FROM {EXTSCHEMA}._candidates({}, ARRAY['', {context}], \
                 {field}, {}::jsonb, {}, {count}) candidates(v))",
                model.name.quoted(),
                request_json(&known).quoted(),
                t.quoted()
            )
        }
    };
    let mut types = vec![pg_sys::TEXTOID; fields.len()];
    types.push(type_oid);
    let expr = parse_select(&filter, &types)[0];
    let (_, mut owner) = crate::model::model_relid_and_owner();
    check_as_owner(expr, (&raw mut owner).cast());
    let elems: Vec<_> = fields.iter().copied().chain([column]).collect();
    let mut substitution = Substitution {
        elems: &elems,
        depth: 0,
    };
    Some(substitute(expr, (&raw mut substitution).cast()))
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
pub fn request_from_json(request: &JsonB) -> Vec<Option<Known>> {
    let fields = request.0.as_array().map_or(&[][..], Vec::as_slice);
    fields
        .iter()
        .map(|f| match f {
            serde_json::Value::String(v) => Some(Known::Value(v.clone())),
            serde_json::Value::Array(vs) => Some(Known::Set(
                vs.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect(),
            )),
            _ => None,
        })
        .collect()
}

/// What the planner knows of request field `e`: a text constant, a parameter bound as a constant
/// for this plan, or a column of `unnest` over constants or of a VALUES list of constants, with
/// at most `limit` values.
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
    let q = *queries.iter().rev().nth((*var).varlevelsup as usize)?;
    let rte =
        PgList::<pg_sys::RangeTblEntry>::from_pg((*q).rtable).get_ptr((*var).varno as usize - 1)?;
    let column = (*var).varattno as usize;
    let consts: Vec<*mut pg_sys::Node> = match (*rte).rtekind {
        pg_sys::RTEKind::RTE_FUNCTION if column == 1 => {
            let functions = PgList::<pg_sys::RangeTblFunction>::from_pg((*rte).functions);
            let [f] = functions.iter_ptr().collect::<Vec<_>>()[..] else {
                return None;
            };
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
            let sub = (*rte).subquery;
            let entry =
                PgList::<pg_sys::TargetEntry>::from_pg((*sub).targetList).get_ptr(column - 1)?;
            let expr = (*entry).expr.cast::<pg_sys::Node>();
            if !is_node(expr, NodeTag::T_Var) || (*expr.cast::<pg_sys::Var>()).varlevelsup != 0 {
                return None;
            }
            return column_values(expr.cast(), &[sub]);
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
unsafe extern "C-unwind" fn has_var(node: *mut pg_sys::Node, cx: *mut c_void) -> bool {
    node.as_ref().is_some_and(|n| match n.type_ {
        NodeTag::T_Var | NodeTag::T_Query => true,
        _ => pg_sys::expression_tree_walker_impl(node, Some(has_var), cx),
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
