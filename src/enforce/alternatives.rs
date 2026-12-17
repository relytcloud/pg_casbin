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
//! - Where the query returns values of an extension's scan (see
//!   `returns_values_of_extension_scan`), every alternative is post-filtered, the others checking
//!   all rows of the rest, fenced in a CTE:
//!   `with rows as materialized (<rest of q>) select .. from rows where <checks> order by ..
//!   limit k offset o`. The planner plans a CTE for itself, so the rest is scanned as it would be
//!   without the checks, with the quals of the query and of candidates alone.
//! - Where every row of the rest of the query is read anyway, the checks that unnest are decided
//!   for all rows at once (see `unnested`), over the same fence, before the query as written
//!   decides them per row; in its place, if they are never decided otherwise.
//!
//! One branch returns rows, so the union is the query's result. The planner turns each gating
//! qual into a one-time filter, plans each alternative for itself and merges their ordered rows.

use super::candidates::{Candidates, bind_params};
use super::inline::{Check, conjuncts, inline_node, make_and, parse_query};
use super::unnested::Unnested;
use crate::pg::{any_node, is_node};
use itertools::Itertools;
use pgrx::pg_sys::{self, NodeTag};
use pgrx::{GucContext, GucFlags, GucRegistry, GucSetting, PgList};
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
        c"When a plain SELECT with enforce as a top-level WHERE condition, ORDER BY and LIMIT k would sort every allowed row, it instead checks the best k times this many rows of the rest of the query, then that many times more, before running as written. 0 or 1 disables it.",
        &OVERFETCH,
        0,
        1000,
        GucContext::Userset,
        GucFlags::default(),
    );
}

pub(super) fn post_filter_enabled() -> bool {
    OVERFETCH.get() > 1
}

/// The nodes of `plan`.
unsafe fn plan_nodes(plan: *mut pg_sys::Plan) -> Vec<*mut pg_sys::Plan> {
    let Some(node) = plan.as_ref() else {
        return vec![];
    };
    let list =
        |plans: *mut pg_sys::List| PgList::<pg_sys::Plan>::from_pg(plans).iter_ptr().collect();
    let inputs: Vec<_> = match node.type_ {
        NodeTag::T_Append => list((*plan.cast::<pg_sys::Append>()).appendplans),
        NodeTag::T_MergeAppend => list((*plan.cast::<pg_sys::MergeAppend>()).mergeplans),
        NodeTag::T_SubqueryScan => vec![(*plan.cast::<pg_sys::SubqueryScan>()).subplan],
        _ => vec![],
    };
    let inputs = inputs.into_iter().chain([node.lefttree, node.righttree]);
    std::iter::once(plan)
        .chain(inputs.flat_map(|input| plan_nodes(input)))
        .collect()
}

/// Whether `plan` sorts more rows than the last round would check, to return the first few.
pub(super) unsafe fn sorts_all_for_limit(plan: *mut pg_sys::Plan) -> bool {
    plan_nodes(plan)
        .into_iter()
        .filter(|&node| (*node).type_ == NodeTag::T_Limit)
        .any(|limit| {
            let mut input = (*limit).lefttree;
            while matches!((*input).type_, NodeTag::T_Result | NodeTag::T_GatherMerge)
                && !(*input).lefttree.is_null()
            {
                input = (*input).lefttree;
            }
            (*input).type_ == NodeTag::T_Sort
                && (*input).plan_rows
                    > (*limit).plan_rows * f64::from(OVERFETCH.get()).powi(ROUNDS as i32)
        })
}

/// The cost of the filters of `plan`'s custom scans that their costs leave out: an index access
/// method's scan may take the planner's quals as its filter without charging for them, which
/// makes a check of every row look free.
pub(super) unsafe fn uncharged_filter_cost(plan: *mut pg_sys::Plan) -> f64 {
    plan_nodes(plan)
        .into_iter()
        .filter(|&node| (*node).type_ == NodeTag::T_CustomScan && !(*node).qual.is_null())
        .map(|scan| {
            let mut filter = pg_sys::QualCost::default();
            pg_sys::cost_qual_eval(&mut filter, (*scan).qual, null_mut());
            let charged = (*scan).total_cost - (*scan).startup_cost;
            let uncharged = filter.startup + filter.per_tuple * (*scan).plan_rows - charged;
            uncharged.max(0.0)
        })
        .sum()
}

/// Whether `index` is of an access method that an extension provides.
unsafe fn is_of_extension_access_method(index: pg_sys::Oid) -> bool {
    let tuple = pg_sys::SearchSysCache1(
        pg_sys::SysCacheIdentifier::RELOID as c_int,
        pg_sys::Datum::from(index),
    );
    if tuple.is_null() {
        return false;
    }
    let access_method = (*pg_sys::GETSTRUCT(tuple).cast::<pg_sys::FormData_pg_class>()).relam;
    pg_sys::ReleaseSysCache(tuple);
    access_method.to_u32() >= pg_sys::FirstNormalObjectId
}

/// Whether an extension's scan may compute values that `query` returns: the select list calls
/// an extension's function on a column of a table with an index of an extension's access method,
/// such as a BM25 score, and an extension proposes scans of its own. Such a scan computes them
/// only where it is planned, which it may be only if it can take every qual on its table.
pub(super) unsafe fn returns_values_of_extension_scan(query: *mut pg_sys::Query) -> bool {
    let proposes_scans = pg_sys::set_rel_pathlist_hook;
    if proposes_scans.is_none() {
        return false;
    }
    let rtable = PgList::<pg_sys::RangeTblEntry>::from_pg((*query).rtable);
    let has_extension_index = |var: *mut pg_sys::Var| {
        let Some(rte) = rtable.get_ptr(((*var).varno as usize).wrapping_sub(1)) else {
            return false;
        };
        if (*var).varlevelsup != 0 || (*rte).rtekind != pg_sys::RTEKind::RTE_RELATION {
            return false;
        }
        let table = pg_sys::table_open((*rte).relid, pg_sys::NoLock as c_int);
        let indexes = pg_sys::RelationGetIndexList(table);
        pg_sys::table_close(table, pg_sys::NoLock as c_int);
        PgList::<c_void>::from_pg(indexes)
            .iter_oid()
            .any(|index| is_of_extension_access_method(index))
    };
    any_node((*query).targetList.cast(), |node| {
        is_node(node, NodeTag::T_FuncExpr) && {
            let call = node.cast::<pg_sys::FuncExpr>();
            (*call).funcid.to_u32() >= pg_sys::FirstNormalObjectId
                && PgList::<pg_sys::Node>::from_pg((*call).args)
                    .iter_ptr()
                    .any(|arg| is_node(arg, NodeTag::T_Var) && has_extension_index(arg.cast()))
        }
    })
}

/// Which alternatives of a query are post-filtered: check rows of the rest of it, its top-level
/// checks left out of its quals.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum PostFiltered {
    None,
    /// The rounds of a top-k.
    Rounds,
    /// Every alternative, the rounds of a top-k among them.
    All,
}

/// The top-level checks of a query's WHERE, for its alternatives to post-filter.
pub(super) struct WhereChecks<'checks> {
    /// The checks as inlined in the query, one qual of its WHERE.
    pub(super) expr: *mut pg_sys::Node,
    pub(super) checks: Vec<&'checks Check>,
    pub(super) post_filtered: PostFiltered,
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

/// The first item in FROM of `query`.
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
        let replaced = conjuncts(written, &[expr])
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
        Self::put_in_from(copy, branch);
    }

    /// Puts `subquery` in FROM of `query` in place of the placeholder, whose column names it
    /// takes.
    unsafe fn put_in_from(subquery: *mut pg_sys::Query, query: *mut pg_sys::Query) {
        let placeholder = from_subquery(query);
        (*placeholder).subquery = subquery;
        (*placeholder).alias = pg_sys::copyObjectImpl((*placeholder).eref.cast()).cast();
    }
}

/// An alternative as the SQL it is parsed from, before the query's parts are put in place.
struct Alternative {
    /// `<name> AS MATERIALIZED (..)`: what its gating qual reads, if anything.
    cte: Option<String>,
    /// `WITH rows AS MATERIALIZED (..) `, if it selects from a fenced copy of the query.
    with_clause: String,
    /// Whether it returns the query's rows.
    gating_qual: String,
    /// What it selects the query's columns from.
    from_clause: String,
    /// ` ORDER BY .. LIMIT ..`, where its rows are not the query's as they come.
    limit_clause: String,
}

/// `WITH <ctes> SELECT .. FROM (<branch> UNION ALL ..) u ORDER BY ..`: a branch per alternative,
/// the query as written the last, each returning rows when no gating qual before it holds.
unsafe fn union_stmt(columns: &Columns, alternatives: &[Alternative]) -> String {
    let names = &columns.names;
    let union = alternatives
        .iter()
        .enumerate()
        .map(|(branch, alternative)| {
            format!(
                "({with_clause}SELECT {names} FROM {from_clause} WHERE {none_before}{gating_qual}{limit_clause})",
                with_clause = alternative.with_clause,
                from_clause = alternative.from_clause,
                none_before = alternatives[..branch]
                    .iter()
                    .map(|earlier| format!(
                        "NOT {gating_qual} AND ",
                        gating_qual = earlier.gating_qual
                    ))
                    .join(""),
                gating_qual = alternative.gating_qual,
                limit_clause = alternative.limit_clause
            )
        })
        .join(" UNION ALL ");
    // One branch sits as deep as several do.
    let union = match alternatives.len() {
        1 => format!("SELECT {names} FROM {union} b"),
        _ => union,
    };
    let ctes = alternatives
        .iter()
        .filter_map(|a| a.cte.as_ref())
        .join(", ");
    format!(
        "{with_clause}SELECT {select} FROM ({union}) u{order_by}",
        with_clause = if ctes.is_empty() {
            ctes
        } else {
            format!("WITH {ctes} ")
        },
        select = columns.select,
        order_by = columns.order_by_clause("u"),
    )
}

/// Replaces plain SELECT `query`, which has `check`, inlined as `expr`, as a top-level qual at
/// `site`, by its alternatives (see the module): one starting from the check's candidates if only
/// the executor can tell whether they are few, and those that post-filter `where_checks`. `query`
/// stays as it is when it has neither.
pub(super) unsafe fn replace(
    query: *mut pg_sys::Query,
    site: QualSite,
    expr: *mut pg_sys::Node,
    check: &Check,
    where_checks: Option<WhereChecks>,
) {
    let candidates = check
        .candidates
        .as_ref()
        .filter(|candidates| candidates.gating_qual.is_some());
    let columns = Columns::new(query);
    let mut post_filter = where_checks.and_then(|checks| PostFilter::new(&columns, checks));
    if candidates.is_none() && post_filter.is_none() {
        return;
    }
    let from_candidates = candidates
        .map(|candidates| FromCandidates::new(site, expr, check, candidates, post_filter.as_mut()));
    let post_filter = post_filter.as_ref();
    let unnested = post_filter.and_then(PostFilter::unnested_rows);
    let gating_qual = post_filter.and_then(|post_filter| post_filter.unnested_gating_qual());
    // Checks that are always unnested leave nothing to decide per row.
    let as_written = (unnested.is_none() || gating_qual.is_some()).then(|| match post_filter {
        Some(post_filter) if post_filter.all => post_filter.all_rows(),
        _ => Rows {
            site,
            expr,
            quals: vec![expr],
            above: None,
            fenced: false,
            unnested: false,
        },
    });
    let alternatives = from_candidates
        .iter()
        .map(|from_candidates| from_candidates.rows.alternative(&columns, post_filter))
        .map(|alternative| Alternative {
            cte: Some("g AS MATERIALIZED (SELECT NULL::boolean AS few)".to_owned()),
            gating_qual: "(SELECT few FROM g)".to_owned(),
            ..alternative
        })
        .chain(post_filter.into_iter().flat_map(|p| p.rounds(&columns)))
        .chain(unnested.iter().map(|rows| {
            let alternative = rows.alternative(&columns, post_filter);
            match gating_qual {
                Some(_) => Alternative {
                    cte: Some("d AS MATERIALIZED (SELECT NULL::boolean AS undecided)".to_owned()),
                    gating_qual: "(SELECT undecided FROM d)".to_owned(),
                    ..alternative
                },
                None => alternative,
            }
        }))
        .chain(
            as_written
                .iter()
                .map(|rows| rows.alternative(&columns, post_filter)),
        )
        .collect_vec();
    let types = post_filter.map_or_else(Vec::new, PostFilter::unnested_param_types);
    let new = parse_query(&union_stmt(&columns, &alternatives), &types);
    let ctes = PgList::<pg_sys::CommonTableExpr>::from_pg((*new).cteList);
    let mut ctes = ctes.iter_ptr();
    let union = (*from_subquery(new)).subquery;
    let branches = PgList::<pg_sys::RangeTblEntry>::from_pg((*union).rtable);
    let mut branches = branches.iter_ptr().map(|rte| (*rte).subquery).collect_vec();

    if let Some(rows) = &as_written {
        let branch = branches.pop().expect("the query as written");
        rows.place(&columns, post_filter, branch);
    }
    if let Some(rows) = &unnested {
        rows.place(&columns, post_filter, branches.pop().expect("its branch"));
    }
    if let Some(from_candidates) = &from_candidates {
        place_gating_qual(from_candidates.gating_qual, ctes.next().expect("g"));
        from_candidates
            .rows
            .place(&columns, post_filter, branches[0]);
    }
    if let Some(post_filter) = post_filter {
        post_filter.place_rounds(&columns, ctes.by_ref());
    }
    if let Some(gating_qual) = gating_qual {
        place_gating_qual(gating_qual, ctes.next().expect("d"));
    }

    (*new).canSetTag = (*query).canSetTag;
    (*new).queryId = (*query).queryId;
    (*new).stmt_location = (*query).stmt_location;
    (*new).stmt_len = (*query).stmt_len;
    *query = *new;
}

/// Puts `gating_qual` in `cte`, which selects it for the branches to read.
unsafe fn place_gating_qual(gating_qual: *mut pg_sys::Node, cte: *mut pg_sys::CommonTableExpr) {
    let gating_qual = pg_sys::copyObjectImpl(gating_qual.cast()).cast();
    let gate = (*cte).ctequery.cast::<pg_sys::Query>();
    // The gating qual moves one level down, into the CTE.
    pg_sys::IncrementVarSublevelsUp(gating_qual, 1, 0);
    (*PgList::<pg_sys::TargetEntry>::from_pg((*gate).targetList)
        .get_ptr(0)
        .expect("a gating qual"))
    .expr = gating_qual.cast();
    (*gate).hasSubLinks = true;
}

/// The rows of a branch of the union: those of the query with `quals` in place of `expr`, a
/// top-level qual at `site`, that `above` holds for.
struct Rows {
    site: QualSite,
    expr: *mut pg_sys::Node,
    quals: Vec<*mut pg_sys::Node>,
    /// A qual of `PostFilter::over_rows`, for the branch to check over the rows.
    above: Option<*mut pg_sys::Node>,
    /// Whether the rows are in a materialized CTE, which the planner plans for itself, as it
    /// would without the checks: the query, or with `above` the rest of it, which the branch
    /// then sorts and limits.
    fenced: bool,
    /// Whether the rows are those of the rest of the query whose keys the unnested checks
    /// allow.
    unnested: bool,
}

impl Rows {
    /// The branch as an alternative that always returns its rows.
    unsafe fn alternative(
        &self,
        columns: &Columns,
        post_filter: Option<&PostFilter>,
    ) -> Alternative {
        let fenced = |placeholder: String, limit_clause: String| {
            (
                format!("WITH rows AS MATERIALIZED ({placeholder}) "),
                "rows".to_owned(),
                limit_clause,
            )
        };
        let (with_clause, from_clause, limit_clause) = match post_filter {
            Some(post_filter) if self.unnested => (
                format!(
                    "WITH rows AS MATERIALIZED ({rest_placeholder}){allowed_ctes} ",
                    rest_placeholder = post_filter.rest_placeholder(columns, true),
                    allowed_ctes = post_filter.allowed_ctes()
                ),
                post_filter.allowed_rows(),
                columns.order_by_clause("rows"),
            ),
            Some(post_filter) if self.fenced && self.above.is_some() => fenced(
                post_filter.rest_placeholder(columns, false),
                columns.order_by_clause("rows"),
            ),
            _ if self.fenced => fenced(
                format!("SELECT {placeholder}", placeholder = columns.placeholder),
                String::new(),
            ),
            _ => (
                String::new(),
                columns.placeholder_from_clause(),
                String::new(),
            ),
        };
        Alternative {
            cte: None,
            with_clause,
            gating_qual: "true".to_owned(),
            from_clause,
            limit_clause,
        }
    }

    /// Puts the rows in `branch`, in place of the placeholder.
    unsafe fn place(
        &self,
        columns: &Columns,
        post_filter: Option<&PostFilter>,
        branch: *mut pg_sys::Query,
    ) {
        if !self.fenced {
            Columns::place(columns.copy(self.site, self.expr, &self.quals), branch);
            return;
        }
        let rest = post_filter.filter(|_| self.above.is_some() || self.unnested);
        let rows = match rest {
            Some(post_filter) => post_filter.rest(columns, &self.quals, None, self.unnested),
            None => columns.copy(self.site, self.expr, &self.quals),
        };
        (*rows).hasSubLinks = true;
        pg_sys::IncrementVarSublevelsUp(rows.cast(), 3, 1);
        let ctes = PgList::<pg_sys::CommonTableExpr>::from_pg((*branch).cteList);
        let cte = ctes.get_ptr(0).expect("rows");
        (*cte).ctequery = rows.cast();
        (*cte).aliascolnames =
            pg_sys::copyObjectImpl((*(*from_subquery(branch)).eref).colnames.cast()).cast();
        let Some(post_filter) = rest else {
            return;
        };
        if self.unnested {
            post_filter.place_allowed(ctes.iter_ptr().skip(1));
        }
        // The branch sits two levels below where the query was: its check one more than a
        // round's, its LIMIT two.
        let moved = |node: *mut pg_sys::Node, levels: c_int| {
            let node = pg_sys::copyObjectImpl(node.cast()).cast::<pg_sys::Node>();
            pg_sys::IncrementVarSublevelsUp(node, levels, 1);
            node
        };
        let quals = &raw mut (*(*branch).jointree).quals;
        *quals = make_and(std::iter::once(*quals).chain(self.above.map(|above| moved(above, 1))));
        (*branch).limitCount = moved((*columns.query).limitCount, 2);
        (*branch).limitOffset = moved((*columns.query).limitOffset, 2);
        (*branch).limitOption = (*columns.query).limitOption;
        (*branch).hasSubLinks = true;
    }
}

/// The alternative starting from candidates: the query with their qual, when CTE g finds them few.
struct FromCandidates {
    rows: Rows,
    /// `few`: that they are few, and the check's quals that read no row hold.
    gating_qual: *mut pg_sys::Node,
}

impl FromCandidates {
    /// For `check`, inlined as `expr` at `site`, with `candidates` to count when the query runs.
    unsafe fn new(
        site: QualSite,
        expr: *mut pg_sys::Node,
        check: &Check,
        candidates: &Candidates,
        post_filter: Option<&mut PostFilter>,
    ) -> Self {
        // With exact candidates, the rows keep the check's quals that read them, not its
        // decision; the others gate them.
        let (row_quals, constant_quals): (Vec<_>, Vec<_>) = if candidates.exact {
            check
                .quals
                .iter()
                .copied()
                .partition(|&qual| pg_sys::contain_var_clause(qual))
        } else {
            (check.conjuncts().1, vec![])
        };
        let gating_qual = candidates.gating_qual.expect("a gating qual");
        let gating_qual = make_and(constant_quals.into_iter().chain([gating_qual]));
        let rows = match post_filter.filter(|post_filter| post_filter.all) {
            Some(post_filter) => {
                let tests_key = |qual: *mut pg_sys::Node| {
                    let test = qual.cast::<pg_sys::NullTest>();
                    is_node(qual, NodeTag::T_NullTest)
                        && (*test).nulltesttype == pg_sys::NullTestType::IS_NOT_NULL
                        && pg_sys::equal((*test).arg.cast(), candidates.key.cast())
                };
                let others = post_filter
                    .checks
                    .iter()
                    .filter(|&&other| !std::ptr::eq(other, check))
                    .flat_map(|other| other.conjuncts().1);
                // The candidates' qual tells that the key is not NULL. A scan takes a test of a
                // column with its other quals.
                let (of_columns, above): (Vec<_>, Vec<_>) = row_quals
                    .into_iter()
                    .filter(|&qual| !(candidates.exact && tests_key(qual)))
                    .chain(others)
                    .partition(|&qual| {
                        let column = (*qual.cast::<pg_sys::NullTest>()).arg.cast::<pg_sys::Var>();
                        is_node(qual, NodeTag::T_NullTest)
                            && is_node(column.cast(), NodeTag::T_Var)
                            && (*column).varlevelsup == 0
                    });
                Rows {
                    site,
                    expr: post_filter.expr,
                    quals: post_filter
                        .candidates_quals
                        .iter()
                        .copied()
                        .chain([candidates.qual])
                        .chain(of_columns)
                        .collect(),
                    above: post_filter.over_rows(above),
                    fenced: true,
                    unnested: false,
                }
            }
            None => Rows {
                site,
                expr,
                quals: row_quals.into_iter().chain([candidates.qual]).collect(),
                above: None,
                fenced: false,
                unnested: false,
            },
        };
        FromCandidates { rows, gating_qual }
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

/// Plain SELECT `query` as a top-k to post-filter in rounds, if it is one and
/// `pgcasbin.overfetch` allows.
unsafe fn top_k(query: *mut pg_sys::Query) -> Option<TopK> {
    let offset = match (*query).limitOffset {
        offset if offset.is_null() => 0,
        offset => int8_const(offset)?,
    };
    let limit = int8_const((*query).limitCount)?;
    if !post_filter_enabled()
        || (*query).sortClause.is_null()
        || (*query).limitOption != pg_sys::LimitOption::LIMIT_OPTION_COUNT
        || limit <= 0
        || offset < 0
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

/// Makes the FROM and WHERE of `query`, a SELECT that is not plain, a plain SELECT in its FROM,
/// which alternatives may replace and the planner pulls up again otherwise:
/// `select count(x0) .. from (select t.a as x0 .. from t where ..) rows group by ..`.
/// `query` has no outer reference. False if it stays as it is: with what such a subquery cannot
/// hold, or where it returns values of an extension's scan, which only that scan computes.
pub(super) unsafe fn push_down_from_where(query: *mut pg_sys::Query) -> bool {
    if !(*query).setOperations.is_null()
        || !(*query).cteList.is_null()
        || !(*query).rowMarks.is_null()
        || returns_values_of_extension_scan(query)
    {
        return false;
    }
    // Its columns are those of the grouping, not of FROM.
    #[cfg(feature = "pg18")]
    if (*query).hasGroupRTE {
        return false;
    }
    let mut read = ReadColumns {
        vars: vec![],
        first: 0,
        depth: 0,
    };
    let context = (&raw mut read).cast();
    let target_list = read_columns((*query).targetList.cast(), context);
    let having_qual = read_columns((*query).havingQual, context);
    let placeholder = read
        .vars
        .iter()
        .enumerate()
        .map(|(i, &var)| typed_null(var.cast(), &format!("x{i}")))
        .join(", ");
    let outer = parse_query(&format!("SELECT FROM (SELECT {placeholder}) rows"), &[]);
    let subquery = (*from_subquery(outer)).subquery;
    let entries = PgList::<pg_sys::TargetEntry>::from_pg((*subquery).targetList);
    for (entry, &var) in entries.iter_ptr().zip(&read.vars) {
        let var = pg_sys::copyObjectImpl(var.cast()).cast::<pg_sys::Var>();
        (*var).varlevelsup = 0;
        (*entry).expr = var.cast();
    }
    (*subquery).rtable = (*query).rtable;
    (*subquery).rteperminfos = (*query).rteperminfos;
    (*subquery).jointree = (*query).jointree;
    (*subquery).hasSubLinks = (*query).hasSubLinks;
    (*subquery).hasRowSecurity = (*query).hasRowSecurity;
    // What it reads of the queries enclosing `query` is one level further up.
    pg_sys::IncrementVarSublevelsUp(subquery.cast(), 1, 1);
    (*query).rtable = (*outer).rtable;
    (*query).rteperminfos = (*outer).rteperminfos;
    (*query).jointree = (*outer).jointree;
    (*query).targetList = target_list.cast();
    (*query).havingQual = having_qual;
    true
}

/// Post-filtering: the checks of a query's WHERE over rows of the rest of it, which returns the
/// columns they read after its own. A round of a top-k checks its best rows, a multiple of those
/// the round before did; the other alternatives, if they post-filter, all rows.
struct PostFilter<'checks> {
    /// The rounds, of a top-k.
    top_k: Option<TopK>,
    /// Whether every alternative post-filters.
    all: bool,
    /// The checks as inlined in the query, one qual of its WHERE.
    expr: *mut pg_sys::Node,
    checks: Vec<&'checks Check>,
    /// The quals of the checks' candidates, which stay quals of the rest.
    candidates_quals: Vec<*mut pg_sys::Node>,
    /// The other conjuncts of the checks, over the rows of the rest.
    qual: Option<*mut pg_sys::Node>,
    /// The checks that unnest, whose keys the rest then returns after the columns read.
    unnested: Vec<&'checks Unnested>,
    /// `qual` without the decisions of those checks.
    unnested_qual: Option<*mut pg_sys::Node>,
    read: ReadColumns,
}

impl<'checks> PostFilter<'checks> {
    /// None if no alternative of the query post-filters `checks`: its select list would be
    /// evaluated for rows the checks deny, which shows where it is volatile.
    unsafe fn new(columns: &Columns, checks: WhereChecks<'checks>) -> Option<Self> {
        let top_k = top_k(columns.query);
        let all = checks.post_filtered == PostFiltered::All;
        let unnested = checks
            .checks
            .iter()
            .filter_map(|check| check.unnested.as_ref())
            .collect_vec();
        if pg_sys::contain_volatile_functions((*columns.query).targetList.cast())
            || (top_k.is_none() && !all && unnested.is_empty())
        {
            return None;
        }
        let (candidates_quals, deciding): (Vec<_>, Vec<_>) =
            checks.checks.iter().map(|check| check.conjuncts()).unzip();
        let not_unnested = checks
            .checks
            .iter()
            .flat_map(|check| match check.unnested {
                Some(_) => check.quals.clone(),
                None => check.conjuncts().1,
            })
            .collect();
        let mut post_filter = PostFilter {
            top_k,
            all,
            expr: checks.expr,
            checks: checks.checks,
            candidates_quals: candidates_quals.into_iter().flatten().collect(),
            qual: None,
            unnested,
            unnested_qual: None,
            read: ReadColumns {
                vars: vec![],
                first: columns.outputs.len(),
                depth: 0,
            },
        };
        post_filter.qual = post_filter.over_rows(deciding.into_iter().flatten().collect());
        post_filter.unnested_qual = post_filter.over_rows(not_unnested);
        Some(post_filter)
    }

    /// The AND of `quals` of the query, over the rows of the rest of it; None for none.
    unsafe fn over_rows(&mut self, quals: Vec<*mut pg_sys::Node>) -> Option<*mut pg_sys::Node> {
        (!quals.is_empty()).then(|| read_columns(make_and(quals), (&raw mut self.read).cast()))
    }

    /// The placeholder of the rest of the query, with the unnested checks' `keys` or without.
    unsafe fn rest_placeholder(&self, columns: &Columns, keys: bool) -> String {
        let read = self
            .read
            .vars
            .iter()
            .enumerate()
            .map(|(i, &var)| typed_null(var.cast(), &format!("x{i}")));
        let keys = (0..self.unnested.len())
            .filter(|_| keys)
            .map(|i| format!("NULL::text AS key{i}"));
        let placeholder = Some(columns.placeholder.clone())
            .filter(|placeholder| !placeholder.is_empty())
            .into_iter()
            .chain(read)
            .chain(keys)
            .join(", ");
        format!("SELECT {placeholder}")
    }

    /// The rest of the query: it with `quals` in place of the checks, returning its columns and
    /// those the checks read, then the unnested checks' `keys` or not; its best `fetched` rows,
    /// or all in no order.
    unsafe fn rest(
        &self,
        columns: &Columns,
        quals: &[*mut pg_sys::Node],
        fetched: Option<i64>,
        keys: bool,
    ) -> *mut pg_sys::Query {
        let rest = columns.copy(QualSite::Where, self.expr, quals);
        let all = PgList::<pg_sys::TargetEntry>::from_pg((*columns.query).targetList);
        let copied = PgList::<pg_sys::TargetEntry>::from_pg((*rest).targetList);
        let entries = all
            .iter_ptr()
            .zip(copied.iter_ptr())
            .filter(|(e, _)| columns.outputs.contains(e))
            .map(|(_, copied)| copied);
        let read_entries = self.read.vars.iter().map(|&var| {
            let var = pg_sys::copyObjectImpl(var.cast()).cast::<pg_sys::Var>();
            (*var).varlevelsup = 0;
            pg_sys::makeTargetEntry(var.cast(), 0, null_mut(), false)
        });
        let key_entries = self.unnested.iter().filter(|_| keys).map(|unnested| {
            let key = pg_sys::copyObjectImpl(unnested.key.cast()).cast();
            pg_sys::makeTargetEntry(key, 0, null_mut(), false)
        });
        (*rest).targetList = entries
            .chain(read_entries)
            .chain(key_entries)
            .enumerate()
            .fold(null_mut(), |list, (i, e)| {
                (*e).resno = (i + 1) as pg_sys::AttrNumber;
                pg_sys::lappend(list, e.cast())
            });
        (*rest).limitOption = pg_sys::LimitOption::LIMIT_OPTION_COUNT;
        (*rest).limitCount = fetched.map_or(null_mut(), |fetched| make_int8_const(fetched));
        (*rest).limitOffset = null_mut();
        if fetched.is_none() {
            (*rest).sortClause = null_mut();
        }
        rest
    }

    /// The branch of the query as written when every alternative post-filters.
    fn all_rows(&self) -> Rows {
        Rows {
            site: QualSite::Where,
            expr: self.expr,
            quals: self.candidates_quals.clone(),
            above: self.qual,
            fenced: true,
            unnested: false,
        }
    }

    /// The branch deciding the checks that unnest for all rows at once, if any does.
    fn unnested_rows(&self) -> Option<Rows> {
        (!self.unnested.is_empty()).then(|| Rows {
            site: QualSite::Where,
            expr: self.expr,
            quals: self.candidates_quals.clone(),
            above: self.unnested_qual,
            fenced: true,
            unnested: true,
        })
    }

    /// That a check that unnests is left to its subquery, where only the executor can tell; None
    /// when one always is, or none unnests.
    unsafe fn unnested_gating_qual(&self) -> Option<*mut pg_sys::Node> {
        let gating_quals: Vec<_> = self
            .unnested
            .iter()
            .map(|unnested| unnested.gating_qual)
            .collect::<Option<_>>()?;
        let gating_quals = gating_quals
            .into_iter()
            .fold(null_mut(), |list, qual| pg_sys::lappend(list, qual.cast()));
        (!gating_quals.is_null()).then(|| pg_sys::make_orclause(gating_quals).cast())
    }

    /// `, allowed0 AS (..) ..`: per check that unnests, the keys of the rows that it allows.
    /// Its parameters come after those of the checks before it.
    fn allowed_ctes(&self) -> String {
        let first_params = self.unnested.iter().scan(0, |next, unnested| {
            let first = *next;
            *next += unnested.fields.len();
            Some(first)
        });
        self.unnested
            .iter()
            .zip(first_params)
            .enumerate()
            .map(|(i, (unnested, first_param))| {
                format!(
                    ", allowed{i} AS (WITH keys AS MATERIALIZED \
                     (SELECT DISTINCT key{i} AS key FROM rows) {allowed_query})",
                    allowed_query = bind_params(&unnested.allowed_query, |k| Some(format!(
                        "${param}",
                        param = first_param + k
                    )))
                )
            })
            .join("")
    }

    /// `(..) rows`: the rows whose keys every check that unnests allows. A full join is hashed
    /// or merged, never a nested loop, however the rows are estimated; it stays one as the
    /// planner sees no qual rejecting NULLs at its level.
    fn allowed_rows(&self) -> String {
        let checks = 0..self.unnested.len();
        format!(
            "(SELECT rows.* FROM rows{joins} WHERE {matched} OFFSET 0) rows",
            joins = checks
                .clone()
                .map(|i| format!(" FULL JOIN allowed{i} ON rows.key{i} = allowed{i}.key"))
                .join(""),
            matched = checks
                .map(|i| format!("COALESCE(rows.key{i} = allowed{i}.key, false)"))
                .join(" AND ")
        )
    }

    /// The types of the parameters of `allowed_ctes`.
    fn unnested_param_types(&self) -> Vec<pg_sys::Oid> {
        let params = self.unnested.iter().map(|unnested| unnested.fields.len());
        vec![pg_sys::TEXTOID; params.sum()]
    }

    /// Puts the request fields in `ctes`, those of `allowed_ctes`, in place of their parameters.
    unsafe fn place_allowed(&self, ctes: impl Iterator<Item = *mut pg_sys::CommonTableExpr>) {
        let fields = self
            .unnested
            .iter()
            .flat_map(|unnested| unnested.fields.iter().copied())
            .collect_vec();
        for cte in ctes {
            (*cte).ctequery = inline_node((*cte).ctequery, &fields);
        }
    }

    /// An alternative per round of a top-k: CTE best<n>, the allowed among the best n rows, when
    /// it has the rows the query returns.
    unsafe fn rounds(&self, columns: &Columns) -> impl Iterator<Item = Alternative> {
        let from_clause = format!(
            "({rest_placeholder}) a",
            rest_placeholder = self.rest_placeholder(columns, false)
        );
        self.top_k.iter().flat_map(move |top_k| {
            let TopK { limit, offset, .. } = *top_k;
            let returned = top_k.returned();
            let from_clause = from_clause.clone();
            top_k.fetched.iter().map(move |fetched| Alternative {
                with_clause: String::new(),
                cte: Some(format!(
                    "best{fetched} AS MATERIALIZED (SELECT {names} \
                     FROM {from_clause} WHERE true{order_by} LIMIT {returned})",
                    names = columns.names,
                    order_by = columns.order_by_clause("a")
                )),
                gating_qual: format!(
                    "(SELECT pg_catalog.count(*) FROM best{fetched}) OPERATOR(pg_catalog.>=) {returned}"
                ),
                from_clause: format!("best{fetched}"),
                limit_clause: format!(
                    "{order_by} LIMIT {limit} OFFSET {offset}",
                    order_by = columns.order_by_clause(&format!("best{fetched}"))
                ),
            })
        })
    }

    /// Puts the parts of each round's CTE in place: the best rows of the rest of the query, under
    /// the checks.
    unsafe fn place_rounds(
        &self,
        columns: &Columns,
        ctes: impl Iterator<Item = *mut pg_sys::CommonTableExpr>,
    ) {
        let fetched = self.top_k.iter().flat_map(|top_k| &top_k.fetched);
        for (&fetched, cte) in fetched.zip(ctes) {
            let best = self.rest(columns, &self.candidates_quals, Some(fetched), false);
            // It sits two levels below where the query was.
            pg_sys::IncrementVarSublevelsUp(best.cast(), 2, 1);
            let round = (*cte).ctequery.cast::<pg_sys::Query>();
            Columns::put_in_from(best, round);
            (*(*round).jointree).quals = self.qual.map_or(null_mut(), |qual| {
                pg_sys::copyObjectImpl(qual.cast()).cast()
            });
            (*round).hasSubLinks = true;
        }
    }
}
