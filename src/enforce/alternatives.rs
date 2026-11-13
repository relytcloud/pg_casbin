//! Alternatives of a plain SELECT whose WHERE has an inlined check as a top-level condition:
//! versions of it with the same result where they apply, which only the running query can tell.
//! They replace the query, each taking its turn when those before it do not apply, and the query
//! as written the last:
//!
//! ```sql
//! with g as materialized (select <few> as few),
//!   best100 as materialized (<round>), best1000 as materialized (<round>)
//! select .. from (
//!   select * from (<q and member>) rows where (select few from g)
//!   union all (select * from best100 where <not few, best100 has k + o rows>
//!              order by .. limit k offset o)
//!   union all (select * from best1000 where <.., best1000 has> order by .. limit k offset o)
//!   union all select * from (<q>) rows where <none applies>
//! ) u order by ..
//! ```
//!
//! - With few candidates (see `Candidates`), the query starts from the rows they match.
//! - A top-k, `ORDER BY .. LIMIT k OFFSET o`, checks the best rows of the rest of the query, a
//!   bounded number per round: a round with k + o allowed rows holds the first k + o of all. An
//!   index that ranks only directly under a LIMIT, such as a BM25 index, then ranks and reads
//!   those rows alone.
//!
//! One alternative returns rows, so the union is the query's result. The planner turns each turn
//! into a one-time filter, plans each alternative for itself and merges their ordered rows.

use super::inline::Check;
use super::rewrite::{make_and, parse_query};
use crate::pg::is_node;
use itertools::Itertools;
use pgrx::pg_sys::{self, NodeTag};
use pgrx::{GucContext, GucFlags, GucRegistry, GucSetting, PgList};
use std::ffi::{CStr, c_int, c_void};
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

pub(super) fn rounds_enabled() -> bool {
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

/// `NULL::<type> AS <name>`, with the type and collation of `expr`.
unsafe fn typed_null(expr: *mut pg_sys::Node, name: &str) -> String {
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

/// The conjuncts of `quals`, of which `expr` is one.
unsafe fn conjuncts(quals: *mut pg_sys::Node, expr: *mut pg_sys::Node) -> Vec<*mut pg_sys::Node> {
    if quals != expr
        && is_node(quals, NodeTag::T_BoolExpr)
        && (*quals.cast::<pg_sys::BoolExpr>()).boolop == pg_sys::BoolExprType::AND_EXPR
    {
        PgList::<pg_sys::Node>::from_pg((*quals.cast::<pg_sys::BoolExpr>()).args)
            .iter_ptr()
            .flat_map(|arg| conjuncts(arg, expr))
            .collect()
    } else {
        vec![quals]
    }
}

/// The first item in FROM of `query`, a subquery.
unsafe fn from_subquery(query: *mut pg_sys::Query) -> *mut pg_sys::RangeTblEntry {
    PgList::<pg_sys::RangeTblEntry>::from_pg((*query).rtable)
        .get_ptr(0)
        .expect("a subquery")
}

/// The columns that the alternatives of plain SELECT `query` return to be unioned: the selected
/// columns, then the hidden sort keys, as c1..cn.
struct Columns {
    outputs: Vec<*mut pg_sys::TargetEntry>,
    /// `c1, ..`
    names: String,
    /// `NULL::<type> AS c1, ..`, standing for a copy of the query until it is put in place.
    placeholder: String,
    /// The selected columns of `u` under their names.
    select: String,
}

impl Columns {
    unsafe fn new(query: *mut pg_sys::Query) -> Self {
        let outputs: Vec<*mut pg_sys::TargetEntry> =
            PgList::<pg_sys::TargetEntry>::from_pg((*query).targetList)
                .iter_ptr()
                .filter(|&e| !(*e).resjunk || (*e).ressortgroupref != 0)
                .collect();
        let names = (1..=outputs.len())
            .map(|column| format!("c{column}"))
            .join(", ");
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
        Columns {
            outputs,
            names,
            placeholder,
            select,
        }
    }

    /// ` ORDER BY ..` as `query` sorts, over the columns of `alias`; empty if it does not sort.
    unsafe fn order_by_clause(&self, query: *mut pg_sys::Query, alias: &str) -> String {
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

    /// A copy of `query` returning these columns, with `conditions` in place of its top-level
    /// WHERE condition `expr`.
    unsafe fn copy(
        &self,
        query: *mut pg_sys::Query,
        expr: *mut pg_sys::Node,
        conditions: &[*mut pg_sys::Node],
    ) -> *mut pg_sys::Query {
        let jointree = (*query).jointree;
        let quals = (*jointree).quals.cast::<pg_sys::Node>();
        let replaced = conjuncts(quals, expr)
            .into_iter()
            .flat_map(|condition| {
                if condition == expr {
                    conditions.to_vec()
                } else {
                    vec![condition]
                }
            })
            .collect_vec();
        (*jointree).quals = if replaced.is_empty() {
            null_mut()
        } else {
            make_and(replaced).cast()
        };
        let copy = pg_sys::copyObjectImpl(query.cast()).cast::<pg_sys::Query>();
        (*jointree).quals = quals.cast();
        for e in PgList::<pg_sys::TargetEntry>::from_pg((*copy).targetList).iter_ptr() {
            if (*e).ressortgroupref != 0 {
                (*e).resjunk = false;
            }
        }
        copy
    }

    /// Puts `copy` in FROM of `alternative`, three levels below where the query was, in place of
    /// the placeholder.
    unsafe fn place(copy: *mut pg_sys::Query, alternative: *mut pg_sys::Query) {
        // It holds the inlined check's subqueries.
        (*copy).hasSubLinks = true;
        pg_sys::IncrementVarSublevelsUp(copy.cast(), 3, 1);
        (*from_subquery(alternative)).subquery = copy;
    }
}

/// A top-k, `ORDER BY .. LIMIT k OFFSET o` with constant k and o.
struct TopK {
    limit: i64,
    offset: i64,
    /// The best rows each round checks.
    fetched: Vec<i64>,
}

impl TopK {
    /// The rows a round needs to allow for it to hold the query's result.
    fn returned(&self) -> i64 {
        self.limit + self.offset
    }
}

/// Plain SELECT `query` as a top-k, if it is one.
unsafe fn top_k(query: *mut pg_sys::Query) -> Option<TopK> {
    let offset = match (*query).limitOffset {
        offset if offset.is_null() => 0,
        offset => int8_const(offset)?,
    };
    let limit = int8_const((*query).limitCount)?;
    if (*query).sortClause.is_null()
        || (*query).limitOption != pg_sys::LimitOption::LIMIT_OPTION_COUNT
        || limit <= 0
        || offset < 0
        || pg_sys::contain_volatile_functions((*query).targetList.cast())
    {
        return None;
    }
    let returned = limit.checked_add(offset)?;
    let fetched = (1..=ROUNDS)
        .map(|round| returned.checked_mul(i64::from(OVERFETCH.get()).checked_pow(round)?))
        .collect::<Option<_>>()?;
    Some(TopK {
        limit,
        offset,
        fetched,
    })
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

/// An alternative as the SQL it is parsed from, before the query's parts are put in place.
struct Alternative {
    /// `<name> AS MATERIALIZED (..)`: what tells whether it applies.
    cte: String,
    /// Whether it applies.
    applies: String,
    /// What it selects the query's columns from.
    from_clause: String,
    /// ` ORDER BY .. LIMIT ..`, where its rows are not the query's as they come.
    limit_clause: String,
}

/// Replaces plain SELECT `query`, whose WHERE has `check`, inlined as `expr`, as a top-level
/// condition, by its alternatives (see the module): one starting from the check's candidates if
/// only the running query can tell whether they are few, and with `rounds`, those of a top-k.
/// `query` stays as it is when it has neither.
pub(super) unsafe fn replace(
    query: *mut pg_sys::Query,
    expr: *mut pg_sys::Node,
    check: &Check,
    rounds: bool,
) {
    let candidates = check
        .candidates
        .as_ref()
        .and_then(|candidates| Some((candidates, candidates.few?)));
    let top_k = rounds.then(|| top_k(query)).flatten();
    if candidates.is_none() && top_k.is_none() {
        return;
    }
    let columns = Columns::new(query);
    let Columns {
        names,
        placeholder,
        select,
        ..
    } = &columns;
    let mut read = ReadColumns {
        vars: vec![],
        first: columns.outputs.len(),
        depth: 0,
    };
    // The check of a round, over the columns its best rows return.
    let round_check = top_k
        .as_ref()
        .map(|_| read_columns(expr, (&raw mut read).cast()));
    let read_placeholder = read
        .vars
        .iter()
        .enumerate()
        .map(|(i, &var)| format!(", {}", typed_null(var.cast(), &format!("x{i}"))))
        .join("");

    let copy_from_clause = format!("(SELECT {placeholder}) rows");
    let few = candidates.map(|_| Alternative {
        cte: "g AS MATERIALIZED (SELECT NULL::boolean AS few)".to_owned(),
        applies: "(SELECT few FROM g)".to_owned(),
        from_clause: copy_from_clause.clone(),
        limit_clause: String::new(),
    });
    let (columns, read_placeholder) = (&columns, &read_placeholder);
    let best = top_k.iter().flat_map(|top_k| {
        top_k.fetched.iter().map(move |fetched| Alternative {
            cte: format!(
                "best{fetched} AS MATERIALIZED (SELECT {names} \
                 FROM (SELECT {placeholder}{read_placeholder}) a WHERE true{order_by} \
                 LIMIT {returned})",
                order_by = columns.order_by_clause(query, "a"),
                returned = top_k.returned()
            ),
            applies: format!(
                "(SELECT pg_catalog.count(*) FROM best{fetched}) OPERATOR(pg_catalog.>=) {returned}",
                returned = top_k.returned()
            ),
            from_clause: format!("best{fetched}"),
            limit_clause: format!(
                "{order_by} LIMIT {limit} OFFSET {offset}",
                order_by = columns.order_by_clause(query, &format!("best{fetched}")),
                limit = top_k.limit,
                offset = top_k.offset
            ),
        })
    });
    let alternatives = few.into_iter().chain(best).collect_vec();
    // An alternative, or the query as written after the last, takes its turn when none before
    // it applies.
    let none_before = |turn: usize| {
        alternatives[..turn]
            .iter()
            .map(|earlier| format!("NOT {applies} AND ", applies = earlier.applies))
            .join("")
    };
    let union = alternatives
        .iter()
        .enumerate()
        .map(|(turn, alternative)| {
            format!(
                "(SELECT {names} FROM {from_clause} WHERE {none_before}{applies}{limit_clause})",
                from_clause = alternative.from_clause,
                none_before = none_before(turn),
                applies = alternative.applies,
                limit_clause = alternative.limit_clause
            )
        })
        .chain([format!(
            "(SELECT {names} FROM {copy_from_clause} WHERE {none_before}true)",
            none_before = none_before(alternatives.len())
        )])
        .join(" UNION ALL ");
    let new = parse_query(
        &format!(
            "WITH {ctes} SELECT {select} FROM ({union}) u{order_by}",
            ctes = alternatives.iter().map(|a| &a.cte).join(", "),
            order_by = columns.order_by_clause(query, "u"),
        ),
        &[],
    );
    let ctes = PgList::<pg_sys::CommonTableExpr>::from_pg((*new).cteList);
    let mut ctes = ctes.iter_ptr();
    let union = (*from_subquery(new)).subquery;
    let turns = PgList::<pg_sys::RangeTblEntry>::from_pg((*union).rtable);
    let mut turns = turns.iter_ptr().map(|rte| (*rte).subquery);

    if let Some((candidates, few)) = candidates {
        let (cte, alternative) = (ctes.next().expect("g"), turns.next().expect("its turn"));
        let g = (*cte).ctequery.cast::<pg_sys::Query>();
        // `few` moves one level down, into g.
        pg_sys::IncrementVarSublevelsUp(few, 1, 0);
        (*PgList::<pg_sys::TargetEntry>::from_pg((*g).targetList)
            .get_ptr(0)
            .expect("few"))
        .expr = few.cast();
        (*g).hasSubLinks = true;
        // With exact candidates, the copy keeps the check's conditions on its rows, not its
        // decision; those that hold or not for all rows go around it, off the scan.
        let (on_rows, once): (Vec<_>, Vec<_>) = if candidates.exact {
            check
                .conditions
                .iter()
                .copied()
                .partition(|&condition| pg_sys::contain_var_clause(condition))
        } else {
            (vec![expr], vec![])
        };
        let copy = columns.copy(query, expr, &on_rows);
        let jointree = (*copy).jointree;
        let quals = (*jointree).quals.cast::<pg_sys::Node>();
        (*jointree).quals = make_and(
            quals
                .as_ref()
                .map(|_| quals)
                .into_iter()
                .chain([candidates.member]),
        )
        .cast();
        Columns::place(copy, alternative);
        // (SELECT few FROM g), at the level of the copy.
        let jointree = (*alternative).jointree;
        let applies = (*jointree).quals.cast::<pg_sys::Node>();
        let few = pg_sys::copyObjectImpl(applies.cast()).cast();
        pg_sys::IncrementVarSublevelsUp(few, 1, 0);
        (*cte).cterefcount += 1;
        lazy_candidates(candidates.member, few);
        let once = once.into_iter().map(|condition| {
            let condition = pg_sys::copyObjectImpl(condition.cast()).cast();
            pg_sys::IncrementVarSublevelsUp(condition, 2, 0);
            condition
        });
        (*jointree).quals = make_and(once.chain([applies])).cast();
    }

    if let (Some(top_k), Some(round_check)) = (&top_k, round_check) {
        // The rest keeps the check's NULL tests of columns, as an index may score rows by its
        // conditions.
        let null_tests = check
            .conditions
            .iter()
            .copied()
            .filter(|&condition| {
                is_node(condition, NodeTag::T_NullTest) && pg_sys::contain_var_clause(condition)
            })
            .collect_vec();
        for (&fetched, cte) in top_k.fetched.iter().zip(&mut ctes) {
            // The rest of `query`, returning its best `fetched` rows and the columns the check
            // reads.
            let best = columns.copy(query, expr, &null_tests);
            let all = PgList::<pg_sys::TargetEntry>::from_pg((*query).targetList);
            let copied = PgList::<pg_sys::TargetEntry>::from_pg((*best).targetList);
            let entries = all
                .iter_ptr()
                .zip(copied.iter_ptr())
                .filter(|(e, _)| columns.outputs.contains(e))
                .map(|(_, copied)| copied);
            let read_entries = read.vars.iter().map(|&var| {
                let var = pg_sys::copyObjectImpl(var.cast()).cast::<pg_sys::Var>();
                (*var).varlevelsup = 0;
                pg_sys::makeTargetEntry(var.cast(), 0, null_mut(), false)
            });
            (*best).targetList =
                entries
                    .chain(read_entries)
                    .enumerate()
                    .fold(null_mut(), |list, (i, e)| {
                        (*e).resno = (i + 1) as pg_sys::AttrNumber;
                        pg_sys::lappend(list, e.cast())
                    });
            (*best).limitCount = make_int8_const(fetched);
            (*best).limitOffset = null_mut();
            // It sits two levels below where `query` was.
            pg_sys::IncrementVarSublevelsUp(best.cast(), 2, 1);
            let round = (*cte).ctequery.cast::<pg_sys::Query>();
            (*from_subquery(round)).subquery = best;
            (*(*round).jointree).quals = pg_sys::copyObjectImpl(round_check.cast()).cast();
            (*round).hasSubLinks = true;
        }
    }

    let as_written = turns.last().expect("the query as written");
    Columns::place(columns.copy(query, expr, &[expr]), as_written);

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
