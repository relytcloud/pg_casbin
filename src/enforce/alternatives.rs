//! Alternatives of a plain SELECT with an inlined check as a top-level qual, of its WHERE or of a
//! table's row-level security policy: versions of it with the same result, of which only the
//! executor can tell the best. They replace the query as a choose-plan operator would, each under
//! a gating qual that holds when none before it does, and the query as written the last:
//!
//! ```sql
//! with g as materialized (select <few> as few),
//!   best100 as materialized (<round>), best1000 as materialized (<round>)
//! select .. from (
//!   select * from (<q and candidates>) rows where (select few from g)
//!   union all (select * from best100 where <not few, best100 has k + o rows>
//!              order by .. limit k offset o)
//!   union all (select * from best1000 where <.., best1000 has> order by .. limit k offset o)
//!   union all select * from (<q>) rows where <no gating qual holds>
//! ) u order by ..
//! ```
//!
//! - With few candidates (see `Candidates`), the query starts from the rows they match.
//! - A top-k, `ORDER BY .. LIMIT k OFFSET o`, is post-filtered: it checks the best rows of the
//!   rest of the query, a bounded number per round, and a round with k + o allowed rows holds the
//!   first k + o of all. The checks of its WHERE, if several, are post-filtered as one. A policy's
//!   check is not, as the rest of the query would read rows the policy hides. An index that ranks
//!   only directly under a LIMIT, such as a BM25 index, then ranks and reads those rows alone.
//!
//! One branch returns rows, so the union is the query's result. The planner turns each gating
//! qual into a one-time filter, plans each alternative for itself and merges their ordered rows.

use super::candidates::Candidates;
use super::inline::{Check, conjuncts, make_and, parse_query};
use crate::pg::is_node;
use itertools::Itertools;
use pgrx::pg_sys::{self, NodeTag};
use pgrx::{GucContext, GucFlags, GucRegistry, GucSetting, PgBox, PgList};
use std::ffi::{CStr, c_int, c_void};
use std::ptr::null_mut;

/// `pgcasbin.overfetch`: the rows a round checks, as a multiple of those the previous one did.
static OVERFETCH: GucSetting<i32> = GucSetting::<i32>::new(10);

/// Rounds of post-filtering before falling back to the query as written.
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

pub(super) fn post_filter_enabled() -> bool {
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

/// The cost of the filters of `plan`'s custom scans that their costs leave out: an index access
/// method's scan may take the planner's quals as its filter without charging for them, which
/// makes a check of every row look free.
pub(super) unsafe fn uncharged_filter_cost(plan: *mut pg_sys::Plan) -> f64 {
    let Some(node) = plan.as_ref() else {
        return 0.0;
    };
    let sum = |plans: *mut pg_sys::List| {
        PgList::<pg_sys::Plan>::from_pg(plans)
            .iter_ptr()
            .map(|child| uncharged_filter_cost(child))
            .sum::<f64>()
    };
    let here = match node.type_ {
        NodeTag::T_CustomScan if !node.qual.is_null() => {
            let mut filter = pg_sys::QualCost::default();
            pg_sys::cost_qual_eval(&mut filter, node.qual, null_mut());
            let charged = node.total_cost - node.startup_cost;
            let uncharged = filter.startup + filter.per_tuple * node.plan_rows - charged;
            uncharged.max(0.0)
        }
        NodeTag::T_Append => sum((*plan.cast::<pg_sys::Append>()).appendplans),
        NodeTag::T_MergeAppend => sum((*plan.cast::<pg_sys::MergeAppend>()).mergeplans),
        NodeTag::T_SubqueryScan => {
            uncharged_filter_cost((*plan.cast::<pg_sys::SubqueryScan>()).subplan)
        }
        _ => 0.0,
    };
    here + uncharged_filter_cost(node.lefttree) + uncharged_filter_cost(node.righttree)
}

/// Where a query keeps top-level quals: its WHERE, or the security quals of one of its tables,
/// which hold the table's row-level security policies and filter its rows before any other qual.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum QualSite {
    Where,
    /// Entry `level` of the security quals of range table entry `table`.
    Security {
        table: usize,
        level: usize,
    },
}

impl QualSite {
    /// The sites of `query`.
    pub(super) unsafe fn all(query: *mut pg_sys::Query) -> Vec<Self> {
        let security = PgList::<pg_sys::RangeTblEntry>::from_pg((*query).rtable)
            .iter_ptr()
            .enumerate()
            .flat_map(|(table, rte)| {
                let levels = PgList::<pg_sys::Node>::from_pg((*rte).securityQuals).len();
                (0..levels).map(move |level| QualSite::Security { table, level })
            })
            .collect_vec();
        std::iter::once(QualSite::Where).chain(security).collect()
    }

    /// The qual of `query` at this site, to read or replace.
    pub(super) unsafe fn qual_mut(self, query: *mut pg_sys::Query) -> *mut *mut pg_sys::Node {
        match self {
            QualSite::Where => (&raw mut (*(*query).jointree).quals).cast(),
            QualSite::Security { table, level } => {
                let rte = PgList::<pg_sys::RangeTblEntry>::from_pg((*query).rtable)
                    .get_ptr(table)
                    .expect("a table");
                (&raw mut (*(*(*rte).securityQuals).elements.add(level)).ptr_value).cast()
            }
        }
    }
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

/// The first item in FROM of `query`, a subquery.
unsafe fn from_subquery(query: *mut pg_sys::Query) -> *mut pg_sys::RangeTblEntry {
    PgList::<pg_sys::RangeTblEntry>::from_pg((*query).rtable)
        .get_ptr(0)
        .expect("a subquery")
}

/// The columns that the alternatives of plain SELECT `query` return to be unioned: the selected
/// columns, then the hidden sort keys, as c1..cn.
struct Columns {
    query: *mut pg_sys::Query,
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
            query,
            outputs,
            names,
            placeholder,
            select,
        }
    }

    /// The placeholder of a copy of the query, as an item in FROM.
    fn placeholder_from_clause(&self) -> String {
        format!(
            "(SELECT {placeholder}) rows",
            placeholder = self.placeholder
        )
    }

    /// ` ORDER BY ..` as the query sorts, over the columns of `alias`; empty if it does not sort.
    unsafe fn order_by_clause(&self, alias: &str) -> String {
        let order = PgList::<pg_sys::SortGroupClause>::from_pg((*self.query).sortClause)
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

    /// A copy of the query returning these columns, with `quals` in place of `expr`, a top-level
    /// qual at `site`.
    unsafe fn copy(
        &self,
        site: QualSite,
        expr: *mut pg_sys::Node,
        quals: &[*mut pg_sys::Node],
    ) -> *mut pg_sys::Query {
        let site_qual = site.qual_mut(self.query);
        let written = *site_qual;
        let replaced = conjuncts(written, Some(expr))
            .into_iter()
            .flat_map(|qual| {
                if qual == expr {
                    quals.to_vec()
                } else {
                    vec![qual]
                }
            })
            .collect_vec();
        *site_qual = if replaced.is_empty() {
            null_mut()
        } else {
            make_and(replaced)
        };
        let copy = pg_sys::copyObjectImpl(self.query.cast()).cast::<pg_sys::Query>();
        *site_qual = written;
        for e in PgList::<pg_sys::TargetEntry>::from_pg((*copy).targetList).iter_ptr() {
            if (*e).ressortgroupref != 0 {
                (*e).resjunk = false;
            }
        }
        copy
    }

    /// Puts `copy` in FROM of `branch`, three levels below where the query was, in place of the
    /// placeholder.
    unsafe fn place(copy: *mut pg_sys::Query, branch: *mut pg_sys::Query) {
        // It holds the inlined check's subqueries.
        (*copy).hasSubLinks = true;
        pg_sys::IncrementVarSublevelsUp(copy.cast(), 3, 1);
        (*from_subquery(branch)).subquery = copy;
    }
}

/// An alternative as the SQL it is parsed from, before the query's parts are put in place.
struct Alternative {
    /// `<name> AS MATERIALIZED (..)`: what its gating qual reads.
    cte: String,
    /// Whether it returns the query's rows.
    gating_qual: String,
    /// What it selects the query's columns from.
    from_clause: String,
    /// ` ORDER BY .. LIMIT ..`, where its rows are not the query's as they come.
    limit_clause: String,
}

/// `WITH <ctes> SELECT .. FROM (<branch> UNION ALL ..) u ORDER BY ..`: a branch per alternative,
/// then the query as written, each returning rows when no gating qual before it holds.
unsafe fn union_stmt(columns: &Columns, alternatives: &[Alternative]) -> String {
    let names = &columns.names;
    let none_before = |branch: usize| {
        alternatives[..branch]
            .iter()
            .map(|earlier| format!("NOT {gating_qual} AND ", gating_qual = earlier.gating_qual))
            .join("")
    };
    let union = alternatives
        .iter()
        .enumerate()
        .map(|(branch, alternative)| {
            format!(
                "(SELECT {names} FROM {from_clause} WHERE {none_before}{gating_qual}{limit_clause})",
                from_clause = alternative.from_clause,
                none_before = none_before(branch),
                gating_qual = alternative.gating_qual,
                limit_clause = alternative.limit_clause
            )
        })
        .chain([format!(
            "(SELECT {names} FROM {from_clause} WHERE {none_before}true)",
            from_clause = columns.placeholder_from_clause(),
            none_before = none_before(alternatives.len())
        )])
        .join(" UNION ALL ");
    format!(
        "WITH {ctes} SELECT {select} FROM ({union}) u{order_by}",
        ctes = alternatives.iter().map(|a| &a.cte).join(", "),
        select = columns.select,
        order_by = columns.order_by_clause("u"),
    )
}

/// Replaces plain SELECT `query`, which has `check`, inlined as `expr`, as a top-level qual at
/// `site`, by its alternatives (see the module): one starting from the check's candidates if only the
/// executor can tell whether they are few, and with `post_filtered`, the rounds of a top-k, which
/// check that qual of its WHERE, a check or several, keeping the NULL tests with it. `query`
/// stays as it is when it has neither.
pub(super) unsafe fn replace(
    query: *mut pg_sys::Query,
    site: QualSite,
    expr: *mut pg_sys::Node,
    check: &Check,
    post_filtered: Option<(*mut pg_sys::Node, Vec<*mut pg_sys::Node>)>,
) {
    let candidates = check
        .candidates
        .as_ref()
        .filter(|candidates| candidates.gating_qual.is_some());
    let post_filtered = post_filtered.and_then(|filtered| Some((top_k(query)?, filtered)));
    if candidates.is_none() && post_filtered.is_none() {
        return;
    }
    let columns = Columns::new(query);
    let post_filter = post_filtered
        .map(|(top_k, (checks, null_tests))| PostFilter::new(top_k, &columns, checks, null_tests));
    let alternatives = candidates
        .map(|_| candidates_alternative(&columns))
        .into_iter()
        .chain(post_filter.iter().flat_map(|p| p.alternatives(&columns)))
        .collect_vec();
    let new = parse_query(&union_stmt(&columns, &alternatives), &[]);
    let ctes = PgList::<pg_sys::CommonTableExpr>::from_pg((*new).cteList);
    let mut ctes = ctes.iter_ptr();
    let union = (*from_subquery(new)).subquery;
    let branches = PgList::<pg_sys::RangeTblEntry>::from_pg((*union).rtable);
    let mut branches = branches.iter_ptr().map(|rte| (*rte).subquery);

    if let Some(candidates) = candidates {
        let (cte, branch) = (
            ctes.next().expect("g"),
            branches.next().expect("its branch"),
        );
        place_candidates(&columns, site, expr, check, candidates, cte, branch);
    }
    if let Some(post_filter) = &post_filter {
        post_filter.place_rounds(&columns, ctes);
    }
    let as_written = branches.last().expect("the query as written");
    Columns::place(columns.copy(site, expr, &[expr]), as_written);

    (*new).canSetTag = (*query).canSetTag;
    (*new).queryId = (*query).queryId;
    (*new).stmt_location = (*query).stmt_location;
    (*new).stmt_len = (*query).stmt_len;
    *query = *new;
}

/// The alternative starting from candidates: the query with their qual, when CTE g finds them few.
fn candidates_alternative(columns: &Columns) -> Alternative {
    Alternative {
        cte: "g AS MATERIALIZED (SELECT NULL::boolean AS few)".to_owned(),
        gating_qual: "(SELECT few FROM g)".to_owned(),
        from_clause: columns.placeholder_from_clause(),
        limit_clause: String::new(),
    }
}

/// Puts the parts of `candidates_alternative` in place: the gating qual of `candidates` in `cte`,
/// and in `branch` a copy of the query with their qual.
unsafe fn place_candidates(
    columns: &Columns,
    site: QualSite,
    expr: *mut pg_sys::Node,
    check: &Check,
    candidates: &Candidates,
    cte: *mut pg_sys::CommonTableExpr,
    branch: *mut pg_sys::Query,
) {
    let gating_qual = candidates.gating_qual.expect("a gating qual");
    let g = (*cte).ctequery.cast::<pg_sys::Query>();
    // The gating qual moves one level down, into g.
    pg_sys::IncrementVarSublevelsUp(gating_qual, 1, 0);
    (*PgList::<pg_sys::TargetEntry>::from_pg((*g).targetList)
        .get_ptr(0)
        .expect("few"))
    .expr = gating_qual.cast();
    (*g).hasSubLinks = true;
    // With exact candidates, the copy keeps the check's quals, not its decision. The
    // pseudoconstant ones of a WHERE go around it, off the scan; a table's security quals filter
    // its rows, not the query's, so they stay.
    let (site_quals, pseudoconstant_quals): (Vec<_>, Vec<_>) = match (candidates.exact, site) {
        (false, _) => (vec![expr], vec![]),
        (true, QualSite::Security { .. }) => (check.quals.clone(), vec![]),
        (true, QualSite::Where) => check
            .quals
            .iter()
            .copied()
            .partition(|&qual| pg_sys::contain_var_clause(qual)),
    };
    let copy = columns.copy(site, expr, &site_quals);
    let site_qual = site.qual_mut(copy);
    let quals = *site_qual;
    *site_qual = make_and(
        quals
            .as_ref()
            .map(|_| quals)
            .into_iter()
            .chain([candidates.qual]),
    );
    Columns::place(copy, branch);
    // (SELECT few FROM g), at the level of the copy.
    let jointree = (*branch).jointree;
    let few = (*jointree).quals.cast::<pg_sys::Node>();
    let few_in_copy = pg_sys::copyObjectImpl(few.cast()).cast();
    pg_sys::IncrementVarSublevelsUp(few_in_copy, 1, 0);
    (*cte).cterefcount += 1;
    gate_candidates(candidates.qual, few_in_copy);
    let pseudoconstant_quals = pseudoconstant_quals.into_iter().map(|qual| {
        let qual = pg_sys::copyObjectImpl(qual.cast()).cast();
        pg_sys::IncrementVarSublevelsUp(qual, 2, 0);
        qual
    });
    (*jointree).quals = make_and(pseudoconstant_quals.chain([few])).cast();
}

/// Makes the candidates of `qual`, `<field> = any(<candidates>)`, `case when <few> then
/// <candidates> end`: an index scan evaluates its key array when the copy is rescanned for g,
/// also when `few` turns the copy off.
unsafe fn gate_candidates(qual: *mut pg_sys::Node, few: *mut pg_sys::Node) {
    let op = qual.cast::<pg_sys::ScalarArrayOpExpr>();
    let mut args = PgList::<pg_sys::Node>::from_pg((*op).args);
    let candidates = args.get_ptr(1).expect("the candidates");
    let (type_oid, collation) = (
        pg_sys::exprType(candidates),
        pg_sys::exprCollation(candidates),
    );
    let mut when = PgBox::<pg_sys::CaseWhen>::alloc_node(NodeTag::T_CaseWhen);
    when.expr = few.cast();
    when.result = candidates.cast();
    when.location = -1;
    let mut case = PgBox::<pg_sys::CaseExpr>::alloc_node(NodeTag::T_CaseExpr);
    case.casetype = type_oid;
    case.casecollid = collation;
    let mut whens = PgList::<pg_sys::CaseWhen>::new();
    whens.push(when.into_pg());
    case.args = whens.into_pg();
    case.defresult = pg_sys::makeNullConst(type_oid, -1, collation).cast();
    case.location = -1;
    args.pop();
    args.push(case.into_pg().cast());
    (*op).args = args.into_pg();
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

/// Post-filtering of a top-k: a round checks the best rows of the rest of the query, a multiple
/// of those the round before did.
struct PostFilter {
    top_k: TopK,
    /// The checks as inlined in the query, one qual of its WHERE.
    expr: *mut pg_sys::Node,
    /// The rest keeps these NULL tests of the checks, as an index may score rows by its quals.
    null_tests: Vec<*mut pg_sys::Node>,
    /// The checks, over the columns a round's best rows return.
    qual: *mut pg_sys::Node,
    /// The columns the check reads, which the best rows return after the query's.
    read: Vec<*mut pg_sys::Var>,
}

impl PostFilter {
    unsafe fn new(
        top_k: TopK,
        columns: &Columns,
        expr: *mut pg_sys::Node,
        null_tests: Vec<*mut pg_sys::Node>,
    ) -> Self {
        let mut read = ReadColumns {
            vars: vec![],
            first: columns.outputs.len(),
            depth: 0,
        };
        let qual = read_columns(expr, (&raw mut read).cast());
        PostFilter {
            top_k,
            expr,
            null_tests,
            qual,
            read: read.vars,
        }
    }

    /// An alternative per round: CTE best<n>, the allowed among the best n rows, when it has the
    /// rows the query returns.
    unsafe fn alternatives(&self, columns: &Columns) -> impl Iterator<Item = Alternative> {
        let TopK { limit, offset, .. } = self.top_k;
        let returned = self.top_k.returned();
        let read_placeholder = self
            .read
            .iter()
            .enumerate()
            .map(|(i, &var)| {
                format!(
                    ", {typed_null}",
                    typed_null = typed_null(var.cast(), &format!("x{i}"))
                )
            })
            .join("");
        self.top_k.fetched.iter().map(move |fetched| Alternative {
            cte: format!(
                "best{fetched} AS MATERIALIZED (SELECT {names} \
                 FROM (SELECT {placeholder}{read_placeholder}) a WHERE true{order_by} \
                 LIMIT {returned})",
                names = columns.names,
                placeholder = columns.placeholder,
                order_by = columns.order_by_clause("a")
            ),
            gating_qual: format!(
                "(SELECT pg_catalog.count(*) FROM best{fetched}) OPERATOR(pg_catalog.>=) {returned}"
            ),
            from_clause: format!("best{fetched}"),
            limit_clause: format!(
                "{order_by} LIMIT {limit} OFFSET {offset}",
                order_by = columns.order_by_clause(&format!("best{fetched}"))
            ),
        })
    }

    /// Puts the parts of each round's CTE in place: the rest of the query, returning its best rows
    /// and the columns the check reads, under the check.
    unsafe fn place_rounds(
        &self,
        columns: &Columns,
        ctes: impl Iterator<Item = *mut pg_sys::CommonTableExpr>,
    ) {
        for (&fetched, cte) in self.top_k.fetched.iter().zip(ctes) {
            let best = columns.copy(QualSite::Where, self.expr, &self.null_tests);
            let all = PgList::<pg_sys::TargetEntry>::from_pg((*columns.query).targetList);
            let copied = PgList::<pg_sys::TargetEntry>::from_pg((*best).targetList);
            let entries = all
                .iter_ptr()
                .zip(copied.iter_ptr())
                .filter(|(e, _)| columns.outputs.contains(e))
                .map(|(_, copied)| copied);
            let read_entries = self.read.iter().map(|&var| {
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
            // It sits two levels below where the query was.
            pg_sys::IncrementVarSublevelsUp(best.cast(), 2, 1);
            let round = (*cte).ctequery.cast::<pg_sys::Query>();
            (*from_subquery(round)).subquery = best;
            (*(*round).jointree).quals = pg_sys::copyObjectImpl(self.qual.cast()).cast();
            (*round).hasSubLinks = true;
        }
    }
}
