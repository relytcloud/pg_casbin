//! Candidate values of the request field an inlined check reads per row: when few can be allowed,
//! the check is inlined with a condition that the field is one of them, listed from the rules when
//! the query runs, so that the planner can start from the rows they match instead of checking rows
//! until it finds them. The check still decides, unless the candidates are exactly the values
//! allowed; see `Model::compile_candidates_query`.

use crate::EXTSCHEMA;
use crate::matcher::CandidateQueries;
use crate::model::{Context, Model};
use crate::pg::{Quote, UnwrapOrPgError, is_node};
use crate::rewrite::inline_expr;
use itertools::Itertools;
use pgrx::pg_sys::{self, NodeTag};
use pgrx::prelude::*;
use pgrx::{FromDatum, GucContext, GucFlags, GucRegistry, GucSetting, JsonB, PgList};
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

/// A count query, its arguments and its result.
type Counted = (String, Vec<Option<String>>, i64);

thread_local! {
    /// The candidates counted for the statement being planned, by count query and arguments.
    static COUNTS: RefCell<Vec<Counted>> = const { RefCell::new(vec![]) };
}

/// Starts planning a statement, which counts candidates once however often it is rewritten.
pub fn forget_counts() {
    COUNTS.with_borrow_mut(Vec::clear);
}

/// Runs `f` with `params` as the parameters bound for the plan being made.
pub fn with_bound_params<R>(params: pg_sys::ParamListInfo, f: impl FnOnce() -> R) -> R {
    // SAFETY: a thread-local of this backend's thread, valid for the thread's lifetime.
    unsafe { crate::pg::scope(BOUND_PARAMS.with(Cell::as_ptr), params, f) }
}

/// What an inlined check gets to start from the few rows it can match (see `filter`).
pub enum Listing {
    /// A condition to add to the check, decided when planning; `exact` when it holds for the
    /// rows the check allows and no others, so that it can stand for the check.
    Filter {
        condition: *mut pg_sys::Node,
        exact: bool,
    },
    /// `few` and `member` for two copies of the check's query, starting from the candidates or
    /// not, of which only one runs, decided when the query runs (see `gate` and `duplicate`).
    Gate(Gate),
}

/// Conditions for two copies of a query, of which only one runs (see `gate` and `duplicate`).
#[derive(Clone, Copy)]
pub struct Gate {
    /// Whether few candidates can be allowed.
    pub few: *mut pg_sys::Node,
    /// Whether the field is a candidate.
    pub member: *mut pg_sys::Node,
    /// Whether the candidates are the values allowed and no others.
    pub exact: bool,
}

/// A request field whose value the planner knows: one value, or one of a few.
#[derive(Clone, Debug, PartialEq)]
pub enum Known {
    Value(String),
    Set(Vec<String>),
}

/// The queries listing the candidates of request field `field` in `enforce_context` (see
/// `Model::candidates`), given the other fields: a value is parameter $i+1, a set is unnested and
/// joined. None if they cannot be listed.
pub fn candidate_queries(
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
pub(crate) fn key_candidates_query(candidates_query: &str, type_name: &str) -> String {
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
pub unsafe fn filter(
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
/// check's plain SELECT `query` of which only one runs (see `duplicate`).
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

/// Whether `query` is a plain SELECT: no aggregates, grouping, DISTINCT, window functions, set
/// operations, locking or WITH, and sorted, if at all, by its types' default orderings.
pub(crate) unsafe fn is_plain_select(query: *mut pg_sys::Query) -> bool {
    let plain = (*query).commandType == pg_sys::CmdType::CMD_SELECT
        && (*query).utilityStmt.is_null()
        && !(*query).hasAggs
        && !(*query).hasWindowFuncs
        && !(*query).hasTargetSRFs
        && !(*query).hasRecursive
        && !(*query).hasModifyingCTE
        && !(*query).hasForUpdate
        && (*query).groupClause.is_null()
        && (*query).groupingSets.is_null()
        && (*query).havingQual.is_null()
        && (*query).distinctClause.is_null()
        && (*query).setOperations.is_null()
        && (*query).cteList.is_null()
        && (*query).rowMarks.is_null();
    let entries = PgList::<pg_sys::TargetEntry>::from_pg((*query).targetList);
    plain
        && PgList::<pg_sys::SortGroupClause>::from_pg((*query).sortClause)
            .iter_ptr()
            .all(|sort_clause| {
                entries
                    .iter_ptr()
                    .find(|&e| (*e).ressortgroupref == (*sort_clause).tleSortGroupRef)
                    .is_some_and(|e| sort_direction(sort_clause, (*e).expr.cast()).is_some())
            })
}

/// `NULL::<type> AS <name>`, with the type and collation of `expr`.
pub(crate) unsafe fn typed_null(expr: *mut pg_sys::Node, name: &str) -> String {
    let text = |c_str: *mut std::ffi::c_char| CStr::from_ptr(c_str).to_string_lossy().into_owned();
    let type_name = text(pg_sys::format_type_with_typemod(
        pg_sys::exprType(expr),
        pg_sys::exprTypmod(expr),
    ));
    let collation = pg_sys::exprCollation(expr);
    let collate_clause = if collation == pg_sys::InvalidOid {
        String::new()
    } else {
        format!(
            " COLLATE {collation_name}",
            collation_name = text(pg_sys::generate_collation_name(collation))
        )
    };
    format!("NULL::{type_name}{collate_clause} AS {name}")
}

/// The columns that copies of plain SELECT `query` return to be unioned: the selected columns,
/// then the hidden sort keys, as c1..cn.
pub(crate) struct UnionColumns {
    pub outputs: Vec<*mut pg_sys::TargetEntry>,
    /// `NULL::<type> AS c1, ..`, standing for a copy until it is put in place.
    pub placeholder: String,
    /// The selected columns of `u` under their names.
    pub select: String,
}

impl UnionColumns {
    pub unsafe fn new(query: *mut pg_sys::Query) -> Self {
        let outputs: Vec<*mut pg_sys::TargetEntry> =
            PgList::<pg_sys::TargetEntry>::from_pg((*query).targetList)
                .iter_ptr()
                .filter(|&e| !(*e).resjunk || (*e).ressortgroupref != 0)
                .collect();
        let placeholder = outputs
            .iter()
            .enumerate()
            .map(|(i, &e)| typed_null((*e).expr.cast(), &format!("c{column}", column = i + 1)))
            .join(", ");
        let select = outputs
            .iter()
            .enumerate()
            .filter(|(_, e)| !(***e).resjunk)
            .map(|(i, &e)| {
                let name = if (*e).resname.is_null() {
                    c"?column?".as_ptr()
                } else {
                    (*e).resname.cast_const()
                };
                format!(
                    "u.c{column} AS {name}",
                    column = i + 1,
                    name = CStr::from_ptr(pg_sys::quote_identifier(name)).to_string_lossy()
                )
            })
            .join(", ");
        UnionColumns {
            outputs,
            placeholder,
            select,
        }
    }

    /// ` ORDER BY ..` as `query` sorts, over the columns of `alias`; empty if it does not sort.
    pub unsafe fn order_by_clause(&self, query: *mut pg_sys::Query, alias: &str) -> String {
        let order = PgList::<pg_sys::SortGroupClause>::from_pg((*query).sortClause)
            .iter_ptr()
            .map(|sort_clause| {
                let (i, e) = self
                    .outputs
                    .iter()
                    .find_position(|&&e| (*e).ressortgroupref == (*sort_clause).tleSortGroupRef)
                    .expect("a sort key");
                format!(
                    "{alias}.c{column} {direction} NULLS {nulls}",
                    column = i + 1,
                    direction =
                        sort_direction(sort_clause, (**e).expr.cast()).expect("a plain SELECT"),
                    nulls = if (*sort_clause).nulls_first {
                        "FIRST"
                    } else {
                        "LAST"
                    }
                )
            })
            .join(", ");
        if order.is_empty() {
            order
        } else {
            format!(" ORDER BY {order}")
        }
    }

    /// A copy of `query` returning these columns.
    pub unsafe fn copy(&self, query: *mut pg_sys::Query) -> *mut pg_sys::Query {
        let copy = pg_sys::copyObjectImpl(query.cast()).cast::<pg_sys::Query>();
        for e in PgList::<pg_sys::TargetEntry>::from_pg((*copy).targetList).iter_ptr() {
            if (*e).ressortgroupref != 0 {
                (*e).resjunk = false;
            }
        }
        copy
    }
}

/// Replaces plain SELECT `query` by two copies of it, each keeping its ORDER BY, LIMIT and OFFSET,
/// unioned under its ORDER BY again:
///
/// ```sql
/// with g as materialized (select <few> as few)
/// select .. from (
///   <q and (select few from g) and member> union all <q and not (select few from g)>
/// ) u order by ..
/// ```
///
/// Only one copy returns rows, so this is `query`'s result; `few` is counted once (see `gate`),
/// in g. With exact candidates, `member` stands for the decision of the inlined `check` in the
/// first copy. `topk`, if given, stands in for the second copy (see `crate::topk::overfetch`).
/// The planner turns `(select few from g)` into a one-time filter in each copy, plans each for
/// itself and merges their ordered rows, reading only as many as its caller does.
pub unsafe fn duplicate(
    query: *mut pg_sys::Query,
    Gate { few, member, exact }: Gate,
    check: *mut pg_sys::Node,
    topk: Option<*mut pg_sys::Query>,
) {
    let columns = UnionColumns::new(query);
    let (branch, select) = (&columns.placeholder, &columns.select);
    let order = columns.order_by_clause(query, "u");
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
    let c_columns = (1..=columns.outputs.len())
        .map(|column| format!("c{column}"))
        .join(", ");
    for (rte, drive) in branches.into_iter().zip([true, false]) {
        // With exact candidates, the first copy keeps the check's conditions on its rows, not its
        // decision; those that hold or not for all rows go around it with the gate, off the scan.
        let exact_check = (drive && exact && is_node(check, NodeTag::T_BoolExpr))
            .then(|| check.cast::<pg_sys::BoolExpr>());
        let mut around = vec![];
        let copy = match (exact_check, topk) {
            (Some(check), _) => {
                let conditions = (*check).args;
                let mut all: Vec<_> = PgList::<pg_sys::Node>::from_pg(conditions)
                    .iter_ptr()
                    .collect();
                all.pop();
                let (on_rows, once): (Vec<_>, Vec<_>) = all
                    .into_iter()
                    .partition(|&condition| pg_sys::contain_var_clause(condition));
                (*check).args = on_rows
                    .into_iter()
                    .chain([pg_sys::makeBoolConst(true, false)])
                    .fold(null_mut(), |list, condition| {
                        pg_sys::lappend(list, condition.cast())
                    });
                let copy = columns.copy(query);
                (*check).args = conditions;
                around = once
                    .into_iter()
                    .map(|condition| {
                        let condition = pg_sys::copyObjectImpl(condition.cast()).cast();
                        pg_sys::IncrementVarSublevelsUp(condition, 2, 0);
                        condition
                    })
                    .collect();
                copy
            }
            (None, Some(topk)) if !drive => topk,
            _ => columns.copy(query),
        };
        // The copy sits this many levels below where `query` was.
        let level = if exact_check.is_some() { 3 } else { 2 };
        let jointree = (*copy).jointree;
        let quals = (*jointree).quals.cast::<pg_sys::Node>();
        let conditions = quals.as_ref().map(|_| quals).into_iter();
        let member = pg_sys::copyObjectImpl(member.cast()).cast::<pg_sys::Node>();
        if drive {
            (*jointree).quals = crate::rewrite::make_and(conditions.chain([member])).cast();
        }
        // Both hold the inlined check's subqueries.
        (*copy).hasSubLinks = true;
        pg_sys::IncrementVarSublevelsUp(copy.cast(), level, 1);
        if drive {
            let few = pg_sys::copyObjectImpl(g_few.cast()).cast();
            pg_sys::IncrementVarSublevelsUp(few, level - 2, 0);
            lazy_candidates(member, few);
        }
        let gated = if exact_check.is_some() {
            let gated = crate::rewrite::parse_query(
                &format!("SELECT {c_columns} FROM (SELECT {branch}) rows"),
                &[],
            );
            (*PgList::<pg_sys::RangeTblEntry>::from_pg((*gated).rtable)
                .get_ptr(0)
                .expect("the copy"))
            .subquery = copy;
            (*gated).hasSubLinks = true;
            gated
        } else {
            copy
        };
        let jointree = (*gated).jointree;
        let quals = (*jointree).quals.cast::<pg_sys::Node>();
        let gate = pg_sys::copyObjectImpl(g_few.cast()).cast();
        (*jointree).quals = crate::rewrite::make_and(
            quals
                .as_ref()
                .map(|_| quals)
                .into_iter()
                .chain(around)
                .chain([if drive { gate } else { not(gate) }]),
        )
        .cast();
        (*rte).subquery = gated;
    }
    (*new).canSetTag = (*query).canSetTag;
    (*new).queryId = (*query).queryId;
    (*new).stmt_location = (*query).stmt_location;
    (*new).stmt_len = (*query).stmt_len;
    *query = *new;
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

/// ASC or DESC for `sort_clause` on `expr`, if it sorts by the default `<` or `>` of the
/// expression's type.
unsafe fn sort_direction(
    sort_clause: *mut pg_sys::SortGroupClause,
    expr: *mut pg_sys::Node,
) -> Option<&'static str> {
    let cache = pg_sys::lookup_type_cache(
        pg_sys::exprType(expr),
        (pg_sys::TYPECACHE_LT_OPR | pg_sys::TYPECACHE_GT_OPR) as i32,
    );
    match (*sort_clause).sortop {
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
