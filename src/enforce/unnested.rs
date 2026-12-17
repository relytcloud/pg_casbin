//! A check unnested: a model whose decision the planner cannot unnest into joins, such as one by
//! priority, is decided per row by a correlated subquery, which costs a scan of many rows a rule
//! lookup each. Where every row is read anyway, the check decides the keys instead, the distinct
//! values of the one request field read per row: many at once, by joins with the rules that an
//! index or a hash serves, and few each by the subquery. The rows join the keys allowed:
//!
//! ```sql
//! with rows as materialized (<rest of q, and its key>),
//!   allowed as (with keys as materialized (select distinct key from rows)
//!               select key from (<keys whose first matching rule allows>) where <many keys>
//!               union all select key from keys where <few keys> and <decision of key>)
//! select .. from (select rows.* from rows full join allowed on rows.key = allowed.key
//!                 where <both sides match> offset 0) rows
//! where <the query's other checks>
//! ```
//!
//! It is an alternative of the query (see `alternatives`), under a gating qual where only the
//! executor can tell that the default decision does not decide the rows.

use super::candidates::{Key, PlanTime, bind_params, candidate_limit, is_deterministic, looks_up};
use super::exceptions::{self, Undecided};
use super::inline::reads_column;
use crate::matcher::FieldSet;
use crate::model::{Context, Model};
use itertools::Itertools;
use pgrx::pg_sys;

pub(super) struct Unnested {
    /// The field read per row, as text of the default collation.
    pub(super) key: *mut pg_sys::Node,
    /// `select key from ..`: the keys of FROM item `keys(key)` that are allowed, with the other
    /// fields as parameters $1..$n.
    pub(super) allowed_query: String,
    /// The request fields, which the parameters stand for.
    pub(super) fields: Vec<*mut pg_sys::Node>,
    /// That the default decision does not decide the rows, where only the executor can tell;
    /// None when it never does.
    pub(super) gating_qual: Option<*mut pg_sys::Node>,
}

impl Unnested {
    /// For request `fields` in `enforce_context`, of which one reads columns of `query` and the
    /// others read none. None if the model's decision does not unnest, if the default decision
    /// decides the rows, which is cheaper, or if the query looks one value of the field up.
    pub(super) unsafe fn new(
        model: &Model,
        enforce_context: Context,
        fields: &[*mut pg_sys::Node],
        query: *mut pg_sys::Query,
        plan_time: &PlanTime,
    ) -> Option<Self> {
        let field = fields
            .iter()
            .positions(|&e| pg_sys::contain_var_clause(e))
            .exactly_one()
            .ok()?;
        let read_per_row = fields[field];
        let others_read_no_column = fields
            .iter()
            .enumerate()
            .all(|(i, &e)| i == field || !reads_column(e));
        if !others_read_no_column
            || !is_deterministic(read_per_row)
            || looks_up(query, Key::new(read_per_row).expr)
        {
            return None;
        }
        let unnested_decision_query = model
            .field_queries(enforce_context, field)
            .unnested_decision_query?;
        let gating_qual =
            match exceptions::undecided(model, enforce_context, fields, query, plan_time) {
                Undecided::Never => return None,
                Undecided::Always => None,
                Undecided::AtRunTime(qual) => Some(qual),
            };
        let key = pg_sys::makeRelabelType(
            pg_sys::copyObjectImpl(read_per_row.cast()).cast(),
            pg_sys::TEXTOID,
            -1,
            pg_sys::DEFAULT_COLLATION_OID,
            pg_sys::CoercionForm::COERCE_IMPLICIT_CAST,
        );
        let decision_query = model.decision_query(enforce_context, FieldSet::from_iter([field]));
        let decision = decision_query
            .strip_prefix("select ")
            .expect("a decision query selects its decision");
        // The joins read every rule that may match a key; the subquery looks a key's rules up.
        let many = format!(
            "(SELECT pg_catalog.count(*) > {limit} FROM (SELECT FROM keys LIMIT {limit} + 1) k)",
            limit = candidate_limit()
        );
        let allowed_query = format!(
            "SELECT key FROM ({unnested_decision_query}) allowed WHERE {many} \
             UNION ALL SELECT key FROM keys WHERE NOT {many} AND {decision}"
        );
        Some(Unnested {
            key: key.cast(),
            allowed_query: bind_params(&allowed_query, |k| {
                (k == field + 1).then(|| "keys.key".to_owned())
            }),
            fields: fields.to_vec(),
            gating_qual,
        })
    }
}
