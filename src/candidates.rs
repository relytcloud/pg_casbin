//! Candidate values of the request field an inlined check reads per row: when few can be allowed,
//! the check is inlined with a condition that the field is one of them, listed from the rules when
//! the query runs, so that the planner can start from the rows they match instead of checking rows
//! until it finds them. The check still decides; see `Model::compile_candidates_query`.

use crate::EXTSCHEMA;
use crate::matcher::CandidateQueries;
use crate::model::{Context, Model};
use crate::pg::{Quote, UnwrapOrPgError, is_node};
use crate::rewrite::inline_expr;
use itertools::Itertools;
use pgrx::pg_sys::{self, NodeTag};
use pgrx::prelude::*;
use pgrx::{FromDatum, GucContext, GucFlags, GucRegistry, GucSetting, JsonB, PgList};
use std::cell::Cell;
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
    // SAFETY: a thread-local of this backend's thread, valid for the thread's lifetime.
    unsafe { crate::pg::scope(BOUND_PARAMS.with(Cell::as_ptr), params, f) }
}

/// What an inlined check gets to start from the few rows it can match (see `filter`).
pub enum Listing {
    /// A condition to add to the check, decided when planning.
    Filter(*mut pg_sys::Node),
    /// `few` and `member` for two copies of the check's query, starting from the candidates or
    /// not, of which only one runs, decided when the query runs (see `gate` and `duplicate`).
    Gate {
        few: *mut pg_sys::Node,
        member: *mut pg_sys::Node,
    },
}

/// A request field whose value the planner knows: one value, or one of a few.
#[derive(Clone, Debug, PartialEq)]
pub enum Known {
    Value(String),
    Set(Vec<String>),
}

/// The queries listing the candidates of request field `field` in context `ctx` (see
/// `Model::candidates`), given the other fields: a value is parameter $i+1, a set is unnested and
/// joined. None if they cannot be listed.
pub fn candidate_queries(
    model: &Model,
    ctx: Context,
    field: usize,
    known: &[Option<Known>],
) -> Option<Rc<CandidateQueries>> {
    let queries = model.candidates(ctx, field)?;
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
                values = values.iter().map(|v| v.quoted()).join(", ")
            )
        })
        .join(" CROSS JOIN ");
    Some(Rc::new(CandidateQueries {
        list_query: format!(
            "SELECT candidates.* FROM {known_from_clause} CROSS JOIN LATERAL ({body}) candidates",
            body = bind(&queries.list_query)
        ),
        open_cond: queries.open_cond.as_ref().map(|open| {
            format!(
                "EXISTS (SELECT FROM {known_from_clause} WHERE {open})",
                open = bind(open)
            )
        }),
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

/// `{key} = ANY (ARRAY(<candidates>))`, with the candidates cast to `key_type`, dropping those
/// not of that type, which cannot match it.
unsafe fn any_candidate_cond(key: &str, candidates_query: &str, key_type: pg_sys::Oid) -> String {
    if key_type == pg_sys::TEXTOID {
        return format!("{key} = ANY (ARRAY({candidates_query}))");
    }
    let t = CStr::from_ptr(pg_sys::format_type_be(key_type)).to_string_lossy();
    format!(
        "{key} = ANY (ARRAY(SELECT v::{t} FROM ({candidates_query}) candidates(v) \
         WHERE pg_catalog.pg_input_is_valid(v, {type_name})))",
        type_name = t.quoted()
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

/// How the check of request `fields` starts from the few rows it can match: a condition that the
/// one field varying per row is a candidate, when the others are known when planning and few
/// values can be allowed, or else a gate deciding that when the query runs (see `gate`).
pub unsafe fn filter(
    model: &Model,
    ctx: Context,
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
    let open = model.candidates(ctx, field)?.open_cond.is_some();
    if open
        || known
            .iter()
            .enumerate()
            .any(|(i, k)| i != field && k.is_none())
    {
        let q = *queries.last()?;
        return top_level
            .then(|| gate(model, ctx, fields, field, &known, q, limit))
            .flatten()
            .map(|(few, member)| Listing::Gate { few, member });
    }
    let queries = candidate_queries(model, ctx, field, &known)?;
    let candidates_query = &queries.list_query;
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
                        "SELECT count(*) FROM ({candidates_query} LIMIT {over_limit}) candidates",
                        over_limit = limit + 1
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
    let (column, type_oid) = typed_key(fields[field]);
    let n = fields.len() + 1;
    let filter_query = match CANDIDATE_FORM.get() {
        CandidateForm::Array => format!(
            "SELECT {cond}",
            cond = any_candidate_cond(&format!("${n}"), candidates_query, type_oid)
        ),
        CandidateForm::Srf => {
            let t = CStr::from_ptr(pg_sys::format_type_be(type_oid)).to_string_lossy();
            let context = [
                ctx.r.to_string(),
                ctx.p.to_string(),
                ctx.e.to_string(),
                ctx.m.to_string(),
            ]
            .into_iter()
            .map(|k| k.quoted())
            .join(", ");
            format!(
                "SELECT ${n} IN (SELECT v::{t} FROM {EXTSCHEMA}._candidates({model}, ARRAY['', {context}], \
                 {field}, {request}::jsonb, {type_name}, {count}) candidates(v))",
                model = model.name.quoted(),
                request = request_json(&known).quoted(),
                type_name = t.quoted()
            )
        }
    };
    let types = std::iter::repeat_n(pg_sys::TEXTOID, fields.len())
        .chain([type_oid])
        .collect_vec();
    let elems = fields.iter().copied().chain([column]).collect_vec();
    Some(Listing::Filter(inline_expr(&filter_query, &types, &elems)))
}

/// When some request fields are known only when the query runs: `few`, whether at most `limit`
/// candidates can be allowed, and `member`, whether the field is one, for two copies of the
/// check's plain SELECT `q` of which only one runs (see `duplicate`).
unsafe fn gate(
    model: &Model,
    ctx: Context,
    fields: &[*mut pg_sys::Node],
    field: usize,
    known: &[Option<Known>],
    q: *mut pg_sys::Query,
    limit: i64,
) -> Option<(*mut pg_sys::Node, *mut pg_sys::Node)> {
    let plain = (*q).commandType == pg_sys::CmdType::CMD_SELECT
        && (*q).utilityStmt.is_null()
        && !(*q).hasAggs
        && !(*q).hasWindowFuncs
        && !(*q).hasTargetSRFs
        && !(*q).hasRecursive
        && !(*q).hasModifyingCTE
        && !(*q).hasForUpdate
        && (*q).groupClause.is_null()
        && (*q).groupingSets.is_null()
        && (*q).havingQual.is_null()
        && (*q).distinctClause.is_null()
        && (*q).setOperations.is_null()
        && (*q).cteList.is_null()
        && (*q).rowMarks.is_null();
    let entries = PgList::<pg_sys::TargetEntry>::from_pg((*q).targetList);
    let sorted_by_default = PgList::<pg_sys::SortGroupClause>::from_pg((*q).sortClause)
        .iter_ptr()
        .all(|s| {
            entries
                .iter_ptr()
                .find(|&e| (*e).ressortgroupref == (*s).tleSortGroupRef)
                .is_some_and(|e| sort_direction(s, (*e).expr.cast()).is_some())
        });
    if !plain || !sorted_by_default {
        return None;
    }
    let (key, key_type) = typed_key(fields[field]);
    // Values are parameters either way, so only the sets change the queries.
    let queries = candidate_queries(model, ctx, field, known)?;
    let candidates_query = &queries.list_query;
    let n = fields.len();
    let member_cond = any_candidate_cond(
        &format!("${param}", param = n + 1),
        candidates_query,
        key_type,
    );
    let few_cond = format!(
        "(SELECT count(*) <= {limit} FROM ({candidates_query} LIMIT {over_limit}) candidates)",
        over_limit = limit + 1
    );
    let few_cond = match &queries.open_cond {
        Some(open) => format!("(NOT ({open}) AND {few_cond})"),
        None => few_cond,
    };
    let types = std::iter::repeat_n(pg_sys::TEXTOID, n)
        .chain([key_type])
        .collect_vec();
    let elems = fields.iter().copied().chain([key]).collect_vec();
    Some((
        inline_expr(&format!("SELECT {few_cond}"), &types, &elems),
        inline_expr(&format!("SELECT {member_cond}"), &types, &elems),
    ))
}

/// Replaces plain SELECT `q` by two copies of it, each keeping `q`'s ORDER BY, LIMIT and OFFSET,
/// unioned under `q`'s ORDER BY again:
///
/// ```sql
/// with g as materialized (select <few> as few)
/// select .. from (
///   <q and (select few from g) and member> union all <q and not (select few from g)>
/// ) u order by ..
/// ```
///
/// Only one copy returns rows, so this is `q`'s result; `few` is counted once (see `gate`), in g.
/// The planner turns `(select few from g)` into a one-time filter in each copy, plans each for
/// itself and merges their ordered rows, reading only as many as its caller does.
pub unsafe fn duplicate(q: *mut pg_sys::Query, few: *mut pg_sys::Node, member: *mut pg_sys::Node) {
    let entries: Vec<*mut pg_sys::TargetEntry> =
        PgList::<pg_sys::TargetEntry>::from_pg((*q).targetList)
            .iter_ptr()
            .collect();
    let sort: Vec<*mut pg_sys::SortGroupClause> =
        PgList::<pg_sys::SortGroupClause>::from_pg((*q).sortClause)
            .iter_ptr()
            .collect();
    let sorts_by = |e: *mut pg_sys::TargetEntry| {
        (*e).ressortgroupref != 0
            && sort
                .iter()
                .any(|&s| (*s).tleSortGroupRef == (*e).ressortgroupref)
    };
    // The copies return the selected columns, then the hidden sort keys.
    let outputs: Vec<*mut pg_sys::TargetEntry> = entries
        .iter()
        .copied()
        .filter(|&e| !(*e).resjunk || sorts_by(e))
        .collect();
    let column =
        |e: *mut pg_sys::TargetEntry| outputs.iter().position(|&o| o == e).expect("an output") + 1;
    let text = |s: *mut std::ffi::c_char| CStr::from_ptr(s).to_string_lossy().into_owned();
    let quote = |name: &str| {
        let name = std::ffi::CString::new(name).expect("no NUL in a name");
        text(pg_sys::quote_identifier(name.as_ptr()).cast_mut())
    };
    let branch = outputs
        .iter()
        .enumerate()
        .map(|(i, &e)| {
            let expr = (*e).expr.cast::<pg_sys::Node>();
            let t = text(pg_sys::format_type_with_typemod(
                pg_sys::exprType(expr),
                pg_sys::exprTypmod(expr),
            ));
            format!("NULL::{t} AS c{column}", column = i + 1)
        })
        .join(", ");
    let select = outputs
        .iter()
        .enumerate()
        .filter(|(_, e)| !(***e).resjunk)
        .map(|(i, &e)| {
            let name = if (*e).resname.is_null() {
                "?column?".to_owned()
            } else {
                text((*e).resname)
            };
            format!("u.c{column} AS {name}", column = i + 1, name = quote(&name))
        })
        .join(", ");
    let order = sort
        .iter()
        .map(|&s| {
            let e = *outputs
                .iter()
                .find(|&&e| (*e).ressortgroupref == (*s).tleSortGroupRef)
                .expect("a sort key");
            format!(
                "u.c{column} {direction} NULLS {nulls}",
                column = column(e),
                direction = sort_direction(s, (*e).expr.cast()).expect("checked by gate"),
                nulls = if (*s).nulls_first { "FIRST" } else { "LAST" }
            )
        })
        .join(", ");
    let order = if order.is_empty() {
        String::new()
    } else {
        format!(" ORDER BY {order}")
    };
    let new = crate::rewrite::parse_query(
        &format!(
            "WITH g AS MATERIALIZED (SELECT NULL::boolean AS few) SELECT {select} FROM \
             (SELECT {branch} WHERE (SELECT few FROM g) UNION ALL SELECT {branch}) u{order}"
        ),
        &[],
    );
    let cte = PgList::<pg_sys::CommonTableExpr>::from_pg((*new).cteList)
        .get_ptr(0)
        .expect("g");
    let g = (*cte).ctequery.cast::<pg_sys::Query>();
    let rtable = PgList::<pg_sys::RangeTblEntry>::from_pg((*new).rtable);
    let union = (*rtable.get_ptr(0).expect("the union")).subquery;
    // `few` moves one level down, into g.
    pg_sys::IncrementVarSublevelsUp(few, 1, 0);
    (*PgList::<pg_sys::TargetEntry>::from_pg((*g).targetList)
        .get_ptr(0)
        .expect("few"))
    .expr = few.cast();
    (*g).hasSubLinks = true;
    let branches: Vec<*mut pg_sys::RangeTblEntry> =
        PgList::<pg_sys::RangeTblEntry>::from_pg((*union).rtable)
            .iter_ptr()
            .collect();
    // (SELECT few FROM g), at the level of a copy.
    let g_few = (*(*(*branches[0]).subquery).jointree)
        .quals
        .cast::<pg_sys::Node>();
    // Each reference counts, though g is materialized whatever the count.
    (*cte).cterefcount += 2;
    let not = |e: *mut pg_sys::Node| {
        let mut args = PgList::<pg_sys::Node>::new();
        args.push(e);
        pg_sys::makeBoolExpr(pg_sys::BoolExprType::NOT_EXPR, args.into_pg(), -1)
            .cast::<pg_sys::Node>()
    };
    for (rte, drive) in branches.into_iter().zip([true, false]) {
        let copy = pg_sys::copyObjectImpl(q.cast()).cast::<pg_sys::Query>();
        for e in PgList::<pg_sys::TargetEntry>::from_pg((*copy).targetList).iter_ptr() {
            if (*e).resjunk && sorts_by(e) {
                (*e).resjunk = false;
            }
        }
        let jointree = (*copy).jointree;
        let quals = (*jointree).quals.cast::<pg_sys::Node>();
        let conditions = quals.as_ref().map(|_| quals).into_iter();
        let member = pg_sys::copyObjectImpl(member.cast()).cast::<pg_sys::Node>();
        if drive {
            (*jointree).quals =
                crate::rewrite::make_and(conditions.chain([member]).collect()).cast();
        }
        // Both hold the inlined check's subqueries.
        (*copy).hasSubLinks = true;
        // The copy sits two levels below where `q` was.
        pg_sys::IncrementVarSublevelsUp(copy.cast(), 2, 1);
        if drive {
            lazy_candidates(member, pg_sys::copyObjectImpl(g_few.cast()).cast());
        }
        let quals = (*jointree).quals.cast::<pg_sys::Node>();
        let gate = pg_sys::copyObjectImpl(g_few.cast()).cast();
        (*jointree).quals = crate::rewrite::make_and(
            quals
                .as_ref()
                .map(|_| quals)
                .into_iter()
                .chain([if drive { gate } else { not(gate) }])
                .collect(),
        )
        .cast();
        (*rte).subquery = copy;
    }
    // The template's columns take the copies' collations.
    let collations: Vec<pg_sys::Oid> = outputs
        .iter()
        .map(|&e| pg_sys::exprCollation((*e).expr.cast()))
        .collect();
    let setop = (*union).setOperations.cast::<pg_sys::SetOperationStmt>();
    (*setop).colCollations = collations
        .iter()
        .fold(null_mut(), |list, &c| pg_sys::lappend_oid(list, c));
    for list in [(*union).targetList, (*new).targetList] {
        for e in PgList::<pg_sys::TargetEntry>::from_pg(list).iter_ptr() {
            let expr = (*e).expr.cast::<pg_sys::Node>();
            if is_node(expr, NodeTag::T_Var) && (*expr.cast::<pg_sys::Var>()).varno == 1 {
                let v = expr.cast::<pg_sys::Var>();
                (*v).varcollid = collations[(*v).varattno as usize - 1];
            }
        }
    }
    (*new).canSetTag = (*q).canSetTag;
    (*new).queryId = (*q).queryId;
    (*new).stmt_location = (*q).stmt_location;
    (*new).stmt_len = (*q).stmt_len;
    *q = *new;
}

/// Makes the candidates of `member`, `<field> = any(<candidates>)`, `case when <few> then
/// <candidates> end`: an index scan evaluates its key array when the copy is rescanned for g,
/// also when `few` turns the copy off.
unsafe fn lazy_candidates(member: *mut pg_sys::Node, few: *mut pg_sys::Node) {
    let op = member.cast::<pg_sys::ScalarArrayOpExpr>();
    let mut args = PgList::<pg_sys::Node>::from_pg((*op).args);
    let candidates = args.get_ptr(1).expect("the candidates");
    let (type_oid, collation) = (
        pg_sys::exprType(candidates),
        pg_sys::exprCollation(candidates),
    );
    let when = pg_sys::palloc0(size_of::<pg_sys::CaseWhen>()).cast::<pg_sys::CaseWhen>();
    (*when).xpr.type_ = NodeTag::T_CaseWhen;
    (*when).expr = few.cast();
    (*when).result = candidates.cast();
    (*when).location = -1;
    let case = pg_sys::palloc0(size_of::<pg_sys::CaseExpr>()).cast::<pg_sys::CaseExpr>();
    (*case).xpr.type_ = NodeTag::T_CaseExpr;
    (*case).casetype = type_oid;
    (*case).casecollid = collation;
    let mut whens = PgList::<pg_sys::CaseWhen>::new();
    whens.push(when);
    (*case).args = whens.into_pg();
    (*case).defresult = pg_sys::makeNullConst(type_oid, -1, collation).cast();
    (*case).location = -1;
    args.pop();
    args.push(case.cast());
    (*op).args = args.into_pg();
}

/// ASC or DESC for sort clause `s` on `expr`, if it sorts by the default `<` or `>` of the
/// expression's type.
unsafe fn sort_direction(
    s: *mut pg_sys::SortGroupClause,
    expr: *mut pg_sys::Node,
) -> Option<&'static str> {
    let cache = pg_sys::lookup_type_cache(
        pg_sys::exprType(expr),
        (pg_sys::TYPECACHE_LT_OPR | pg_sys::TYPECACHE_GT_OPR) as i32,
    );
    match (*s).sortop {
        op if op == (*cache).lt_opr => Some("ASC"),
        op if op == (*cache).gt_opr => Some("DESC"),
        _ => None,
    }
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
pub fn request_from_json(request: JsonB) -> Vec<Option<Known>> {
    let serde_json::Value::Array(fields) = request.0 else {
        return vec![];
    };
    fields
        .into_iter()
        .map(|f| match f {
            serde_json::Value::String(v) => Some(Known::Value(v)),
            serde_json::Value::Array(vs) => Some(Known::Set(
                vs.into_iter()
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
    let q = *queries.iter().rev().nth((*var).varlevelsup as usize)?;
    let rte =
        PgList::<pg_sys::RangeTblEntry>::from_pg((*q).rtable).get_ptr((*var).varno as usize - 1)?;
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
