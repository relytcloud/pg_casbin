//! Top-k over the rows a check allows, `.. WHERE enforce(..) ORDER BY .. LIMIT k`, when no plan
//! reads rows in order: instead of sorting every allowed row, check the best rows of the rest of
//! the query, a bounded number per round, and fall back to the query as written when too few of
//! them are allowed. An index that ranks only directly under a LIMIT, such as a BM25 index, then
//! ranks and reads those rows alone.

use super::copies::{UnionColumns, is_plain_select, typed_null};
use super::rewrite::{make_and, parse_query};
use crate::pg::is_node;
use itertools::Itertools;
use pgrx::pg_sys::{self, NodeTag};
use pgrx::{GucContext, GucFlags, GucRegistry, GucSetting, PgList};
use std::ffi::{c_int, c_void};
use std::ptr::null_mut;

/// `pgcasbin.overfetch`: the rows a round checks, as a multiple of those the previous one did.
static OVERFETCH: GucSetting<i32> = GucSetting::<i32>::new(10);

/// Rounds before falling back to the query as written.
const ROUNDS: u32 = 2;

pub(super) fn register_gucs() {
    GucRegistry::define_int_guc(
        c"pgcasbin.overfetch",
        c"Best rows a top-k query checks first, as a multiple of its LIMIT.",
        c"When a plain SELECT with enforce as a top-level WHERE condition, ORDER BY and LIMIT k would sort every allowed row, it instead checks the best k times this many rows of the rest of the query, then that many times more, before running as written. 0 disables it.",
        &OVERFETCH,
        0,
        1000,
        GucContext::Userset,
        GucFlags::default(),
    );
}

pub(super) fn enabled() -> bool {
    OVERFETCH.get() > 0
}

/// Whether `plan` sorts more rows than the last round would check, to return the first few.
pub(super) unsafe fn sorts_all_for_limit(plan: *mut pg_sys::Plan) -> bool {
    let Some(node) = plan.as_ref() else {
        return false;
    };
    let any = |plans: *mut pg_sys::List| {
        PgList::<pg_sys::Plan>::from_pg(plans)
            .iter_ptr()
            .any(|child| sorts_all_for_limit(child))
    };
    let below = match node.type_ {
        NodeTag::T_Limit => {
            let mut input = node.lefttree;
            while matches!((*input).type_, NodeTag::T_Result | NodeTag::T_GatherMerge)
                && !(*input).lefttree.is_null()
            {
                input = (*input).lefttree;
            }
            (*input).type_ == NodeTag::T_Sort
                && (*input).plan_rows
                    > node.plan_rows * f64::from(OVERFETCH.get()).powi(ROUNDS as i32)
        }
        NodeTag::T_Append => any((*plan.cast::<pg_sys::Append>()).appendplans),
        NodeTag::T_MergeAppend => any((*plan.cast::<pg_sys::MergeAppend>()).mergeplans),
        NodeTag::T_SubqueryScan => {
            sorts_all_for_limit((*plan.cast::<pg_sys::SubqueryScan>()).subplan)
        }
        _ => false,
    };
    below || sorts_all_for_limit(node.lefttree) || sorts_all_for_limit(node.righttree)
}

/// The value of bigint expression `node` if it is constant and not NULL.
unsafe fn int8_const(node: *mut pg_sys::Node) -> Option<i64> {
    let node = pg_sys::eval_const_expressions(null_mut(), node);
    if !is_node(node, NodeTag::T_Const) {
        return None;
    }
    let c = node.cast::<pg_sys::Const>();
    ((*c).consttype == pg_sys::INT8OID && !(*c).constisnull).then(|| (*c).constvalue.value() as i64)
}

unsafe fn make_int8_const(value: i64) -> *mut pg_sys::Node {
    pg_sys::makeConst(
        pg_sys::INT8OID,
        -1,
        pg_sys::InvalidOid,
        size_of::<i64>() as c_int,
        pg_sys::Datum::from(value),
        false,
        true,
    )
    .cast()
}

/// The conjuncts of `quals`, of which `check` is one.
unsafe fn conjuncts(quals: *mut pg_sys::Node, check: *mut pg_sys::Node) -> Vec<*mut pg_sys::Node> {
    if quals != check
        && is_node(quals, NodeTag::T_BoolExpr)
        && (*quals.cast::<pg_sys::BoolExpr>()).boolop == pg_sys::BoolExprType::AND_EXPR
    {
        PgList::<pg_sys::Node>::from_pg((*quals.cast::<pg_sys::BoolExpr>()).args)
            .iter_ptr()
            .flat_map(|arg| conjuncts(arg, check))
            .collect()
    } else {
        vec![quals]
    }
}

/// The columns of a query's tables that an expression of it reads, to be read from a subquery
/// returning them after `first` other columns instead.
struct ReadColumns {
    vars: Vec<*mut pg_sys::Var>,
    first: usize,
    depth: pg_sys::Index,
}

/// Moves an expression into a subquery of its query, over a subquery returning the columns it
/// reads: those become columns of that subquery, and outer references are one level further up.
#[pgrx::pg_guard]
unsafe extern "C-unwind" fn read_columns(
    node: *mut pg_sys::Node,
    context: *mut c_void,
) -> *mut pg_sys::Node {
    let Some(n) = node.as_ref() else {
        return node;
    };
    let columns = &mut *context.cast::<ReadColumns>();
    match n.type_ {
        NodeTag::T_Var => {
            let var = node.cast::<pg_sys::Var>();
            if (*var).varlevelsup != columns.depth {
                let moved = pg_sys::copyObjectImpl(node.cast()).cast::<pg_sys::Var>();
                if (*var).varlevelsup > columns.depth {
                    (*moved).varlevelsup += 1;
                }
                return moved.cast();
            }
            let position = columns
                .vars
                .iter()
                .position(|&v| (*v).varno == (*var).varno && (*v).varattno == (*var).varattno)
                .unwrap_or_else(|| {
                    columns.vars.push(var);
                    columns.vars.len() - 1
                });
            pg_sys::makeVar(
                1,
                (columns.first + position + 1) as pg_sys::AttrNumber,
                (*var).vartype,
                (*var).vartypmod,
                (*var).varcollid,
                columns.depth,
            )
            .cast()
        }
        NodeTag::T_Query => {
            columns.depth += 1;
            let query =
                pg_sys::query_tree_mutator_impl(node.cast(), Some(read_columns), context, 0);
            columns.depth -= 1;
            query.cast()
        }
        _ => pg_sys::expression_tree_mutator_impl(node, Some(read_columns), context),
    }
}

/// For plain SELECT `query` with ORDER BY and constant LIMIT k and OFFSET o, whose WHERE has the
/// inlined `check` as a top-level condition, a query with the same result that checks the best
/// rows first:
///
/// ```sql
/// with best100 as materialized (
///   select .. from (<q without check> order by .. limit <10 (k + o)>) a
///   where <check> order by .. limit <k + o>),
/// best1000 as materialized (<the same over the best 100 (k + o)>)
/// select .. from (
///   select * from best100 where <best100 has k + o rows>
///   union all select * from best1000 where <best100 has not, best1000 has>
///   union all <q limit k + o> where <neither has>
/// ) u order by .. limit k offset o
/// ```
///
/// A round with k + o allowed rows holds the first k + o of all, as it read the best rows; only
/// the first round to have them, or else `query`, returns rows. `as_branch` also returns the
/// hidden sort keys, as a copy of `duplicate` does. None if `query` is not of that shape.
pub(super) unsafe fn overfetch(
    query: *mut pg_sys::Query,
    check: *mut pg_sys::Node,
    as_branch: bool,
) -> Option<*mut pg_sys::Query> {
    let offset = match (*query).limitOffset {
        offset if offset.is_null() => 0,
        offset => int8_const(offset)?,
    };
    let limit = int8_const((*query).limitCount)?;
    if !is_plain_select(query)
        || (*query).sortClause.is_null()
        || (*query).limitOption != pg_sys::LimitOption::LIMIT_OPTION_COUNT
        || limit <= 0
        || offset < 0
        || pg_sys::contain_volatile_functions((*query).targetList.cast())
    {
        return None;
    }
    let returned = limit.checked_add(offset)?;
    let fetched: Vec<i64> = (1..=ROUNDS)
        .map(|round| returned.checked_mul(i64::from(OVERFETCH.get()).checked_pow(round)?))
        .collect::<Option<_>>()?;

    let jointree = (*query).jointree;
    let quals = (*jointree).quals.cast::<pg_sys::Node>();
    // The rest keeps the check's NULL tests of columns, as an index may score rows by its
    // conditions.
    let null_tests = conjuncts(check, null_mut())
        .into_iter()
        .filter(|&condition| {
            is_node(condition, NodeTag::T_NullTest) && pg_sys::contain_var_clause(condition)
        });
    let rest = conjuncts(quals, check)
        .into_iter()
        .filter(|&condition| condition != check)
        .chain(null_tests)
        .collect_vec();
    let columns = UnionColumns::new(query);
    let mut read = ReadColumns {
        vars: vec![],
        first: columns.outputs.len(),
        depth: 0,
    };
    let check = read_columns(check, (&raw mut read).cast());

    // The rest of `query`, returning its best `fetched` rows and the columns the check reads.
    let best = |fetched: i64| {
        (*jointree).quals = if rest.is_empty() {
            null_mut()
        } else {
            make_and(rest.iter().copied()).cast()
        };
        let copy = pg_sys::copyObjectImpl(query.cast()).cast::<pg_sys::Query>();
        (*jointree).quals = quals.cast();
        let copied = PgList::<pg_sys::TargetEntry>::from_pg((*copy).targetList);
        let all = PgList::<pg_sys::TargetEntry>::from_pg((*query).targetList);
        let entries = all
            .iter_ptr()
            .zip(copied.iter_ptr())
            .filter(|(e, _)| columns.outputs.contains(e))
            .map(|(_, copied)| {
                (*copied).resjunk = false;
                copied
            });
        let read_entries = read.vars.iter().map(|&var| {
            let var = pg_sys::copyObjectImpl(var.cast()).cast::<pg_sys::Var>();
            (*var).varlevelsup = 0;
            pg_sys::makeTargetEntry(var.cast(), 0, null_mut(), false)
        });
        (*copy).targetList =
            entries
                .chain(read_entries)
                .enumerate()
                .fold(null_mut(), |list, (i, e)| {
                    (*e).resno = (i + 1) as pg_sys::AttrNumber;
                    pg_sys::lappend(list, e.cast())
                });
        (*copy).limitCount = make_int8_const(fetched);
        (*copy).limitOffset = null_mut();
        // The copy sits two levels below where `query` was.
        pg_sys::IncrementVarSublevelsUp(copy.cast(), 2, 1);
        copy
    };

    let c_columns = (1..=columns.outputs.len())
        .map(|column| format!("c{column}"))
        .join(", ");
    let read_placeholder = read
        .vars
        .iter()
        .enumerate()
        .map(|(i, &var)| format!(", {}", typed_null(var.cast(), &format!("x{i}"))))
        .join("");
    let rounds_clause = fetched
        .iter()
        .map(|fetched| {
            format!(
                "best{fetched} AS MATERIALIZED (SELECT {c_columns} \
                 FROM (SELECT {placeholder}{read_placeholder}) a WHERE true{order_by} \
                 LIMIT {returned})",
                placeholder = columns.placeholder,
                order_by = columns.order_by_clause(query, "a"),
            )
        })
        .join(", ");
    let enough = |round: usize| {
        format!(
            "(SELECT pg_catalog.count(*) FROM best{fetched}) OPERATOR(pg_catalog.>=) {returned}",
            fetched = fetched[round]
        )
    };
    // A round, or the query as written after the last, runs when no earlier round had enough
    // rows.
    let none_before = |round: usize| {
        (0..round)
            .map(|earlier| format!("NOT {enough} AND ", enough = enough(earlier)))
            .join("")
    };
    let rounds_union = fetched
        .iter()
        .enumerate()
        .map(|(round, fetched)| {
            format!(
                "SELECT {c_columns} FROM best{fetched} WHERE {none_before}{enough}",
                none_before = none_before(round),
                enough = enough(round)
            )
        })
        .join(" UNION ALL ");
    let select = if as_branch {
        &c_columns
    } else {
        &columns.select
    };
    let new = parse_query(
        &format!(
            "WITH {rounds_clause} SELECT {select} FROM \
             ({rounds_union} UNION ALL SELECT {placeholder} WHERE {none_before}true) u{order_by}",
            placeholder = columns.placeholder,
            none_before = none_before(fetched.len()),
            order_by = columns.order_by_clause(query, "u"),
        ),
        &[],
    );

    let subquery = |query: *mut pg_sys::Query, i: usize| {
        PgList::<pg_sys::RangeTblEntry>::from_pg((*query).rtable)
            .get_ptr(i)
            .expect("a subquery")
    };
    for (cte, &fetched) in PgList::<pg_sys::CommonTableExpr>::from_pg((*new).cteList)
        .iter_ptr()
        .zip(&fetched)
    {
        let round = (*cte).ctequery.cast::<pg_sys::Query>();
        (*subquery(round, 0)).subquery = best(fetched);
        (*(*round).jointree).quals = pg_sys::copyObjectImpl(check.cast()).cast();
        (*round).hasSubLinks = true;
    }
    let union = (*subquery(new, 0)).subquery;
    let as_written = subquery(union, ROUNDS as usize);
    let none_had_enough = (*(*(*as_written).subquery).jointree)
        .quals
        .cast::<pg_sys::Node>();
    let copy = columns.copy(query);
    (*copy).limitCount = make_int8_const(returned);
    (*copy).limitOffset = null_mut();
    pg_sys::IncrementVarSublevelsUp(copy.cast(), 2, 1);
    (*(*copy).jointree).quals =
        make_and([(*(*copy).jointree).quals.cast(), none_had_enough]).cast();
    (*copy).hasSubLinks = true;
    (*as_written).subquery = copy;

    (*new).limitCount = (*query).limitCount;
    (*new).limitOffset = (*query).limitOffset;
    (*new).canSetTag = (*query).canSetTag;
    (*new).queryId = (*query).queryId;
    (*new).stmt_location = (*query).stmt_location;
    (*new).stmt_len = (*query).stmt_len;
    Some(new)
}
