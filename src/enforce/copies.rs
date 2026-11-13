//! Replacing a plain SELECT by a union of copies of it, of which conditions known when the query
//! runs let one return rows.

use super::rewrite::{make_and, parse_query};
use crate::pg::is_node;
use itertools::Itertools;
use pgrx::PgList;
use pgrx::pg_sys::{self, NodeTag};
use std::ffi::CStr;
use std::ptr::null_mut;

/// Conditions for two copies of a query, of which only one runs (see `candidates::gate` and `duplicate`).
#[derive(Clone, Copy)]
pub(super) struct Gate {
    /// Whether few candidates can be allowed.
    pub few: *mut pg_sys::Node,
    /// Whether the field is a candidate.
    pub member: *mut pg_sys::Node,
    /// Whether the candidates are the values allowed and no others.
    pub exact: bool,
}

/// Whether `query` is a plain SELECT: no aggregates, grouping, DISTINCT, window functions, set
/// operations, locking or WITH, and sorted, if at all, by its types' default orderings.
pub(super) unsafe fn is_plain_select(query: *mut pg_sys::Query) -> bool {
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
pub(super) unsafe fn typed_null(expr: *mut pg_sys::Node, name: &str) -> String {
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
pub(super) struct UnionColumns {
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
/// first copy. `topk`, if given, stands in for the second copy (see `topk::overfetch`).
/// The planner turns `(select few from g)` into a one-time filter in each copy, plans each for
/// itself and merges their ordered rows, reading only as many as its caller does.
pub(super) unsafe fn duplicate(
    query: *mut pg_sys::Query,
    Gate { few, member, exact }: Gate,
    check: *mut pg_sys::Node,
    topk: Option<*mut pg_sys::Query>,
) {
    let columns = UnionColumns::new(query);
    let (branch, select) = (&columns.placeholder, &columns.select);
    let order = columns.order_by_clause(query, "u");
    let new = parse_query(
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
            (*jointree).quals = make_and(conditions.chain([member])).cast();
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
            let gated = parse_query(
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
        (*jointree).quals = make_and(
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
