//! The default decision of a request field: that of its values no rule names, which is the same
//! for all of them. A check of many rows then decides the named values alone, once, and the
//! exceptions among them tell a row's decision.

use super::candidates::{Disjunct, list_query, where_clause};
use super::{Error, RuleScan};
use crate::model::{Effect, Key, Matcher, Model};
use itertools::{Either, Itertools};

/// What `Model::compile_exception_queries` returns, with the other request fields as $1..$n and
/// `$n+1` a prefix that every value of the field starts with.
pub struct ExceptionQueries {
    /// `select v from ...`: the values rules name, a superset; None if they name none.
    pub named_query: Option<String>,
    /// `select <decision>` of a value no rule names.
    pub default_decision_query: String,
    /// A condition that holds when a rule matches some such values and not others: a wildcard
    /// pattern that goes on after the prefix.
    pub varying_condition: Option<String>,
}

impl Model {
    /// The default decision of request field `field` by matcher `m` with `effect` over the rules
    /// of policy definition `rules`, and the values rules name, which may be decided otherwise.
    /// None for an effect whose decision the planner unnests into joins itself, or if the matcher
    /// reads the field in a way that tells unnamed values apart.
    pub(crate) fn compile_exception_queries(
        &self,
        m: &Matcher,
        effect: Effect,
        rules: Option<Key<'p'>>,
        field: usize,
    ) -> Result<Option<ExceptionQueries>, Error> {
        if rules.is_none() || !matches!(effect, Effect::Priority | Effect::SubjectPriority) {
            return Ok(None);
        }
        let Some(disjuncts) = self.bound(m).disjuncts(&m.root, field)? else {
            return Ok(None);
        };
        let (listed, open): (Vec<Disjunct>, Vec<Disjunct>) = disjuncts
            .into_iter()
            .partition(|disjunct| disjunct.value.is_some());
        if open.iter().any(|disjunct| disjunct.lossy) {
            return Ok(None);
        }
        let prefix = format!("${n}", n = self.requests[m.r.unwrap_or_default()].len() + 1);
        // Per pattern: every value with the prefix matches it, or only some do.
        let (always, varying): (Vec<String>, Vec<String>) = open
            .iter()
            .flat_map(|disjunct| {
                let prefixed = disjunct.wildcard_patterns.iter().map(|pattern| {
                    let before = format!("left({pattern}, strpos({pattern}, '*') - 1)");
                    [
                        format!("starts_with({prefix}, {before})"),
                        format!(
                            "starts_with({before}, {prefix}) \
                             and length({before}) > length({prefix})"
                        ),
                    ]
                });
                prefixed
                    .multi_cartesian_product()
                    .map(|prefixed| {
                        let conditions = where_clause(disjunct.terms.iter().chain(&prefixed));
                        format!("({conditions})")
                    })
                    .enumerate()
            })
            .partition_map(|(case, condition)| match case {
                0 => Either::Left(condition),
                _ => Either::Right(condition),
            });
        let from = self.rules_from_item(rules);
        let default_scan = RuleScan {
            rules: from.clone(),
            where_clause: match &always[..] {
                [] => "(false)".into(),
                always => format!("({matching})", matching = always.join(" or ")),
            },
        };
        Ok(Some(ExceptionQueries {
            named_query: (!listed.is_empty()).then(|| list_query(&listed, &from, "")),
            default_decision_query: format!(
                "select {decision}",
                decision = self.decision(effect, rules, "", &[default_scan])
            ),
            varying_condition: (!varying.is_empty()).then(|| {
                format!(
                    "exists (select 1 from {from} where {varying})",
                    varying = varying.join(" or ")
                )
            }),
        }))
    }
}
