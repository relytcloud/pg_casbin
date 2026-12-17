//! OR-expansion of a matcher for its decision query: an OR with an arm that no index serves by the
//! row of the enclosing query keeps all its arms off the rule indexes, so the matcher is taken
//! to disjuncts that each scan the rules on their own.
//!
//! - Arms that only read the row stay one OR, which the planner serves with a bitmap OR of index
//!   scans where its estimates favor one.
//! - An arm asking something of a rule whatever the row, as keyMatch does of a pattern with `*`,
//!   scans the rules that have it, read once into an array.

use super::{
    Bound, Deparse, Error, FieldSet, KeyMatch, MAX_DISJUNCTS, Operand, conjuncts, equality,
    key_match_call,
};
use crate::model::Key;
use itertools::Itertools;
use rhai::{Expr, FnCallExpr};

/// The rules matching a disjunct of a matcher: FROM item `p` and a WHERE clause over it.
pub(super) struct RuleScan {
    pub(super) rules: String,
    pub(super) where_clause: String,
}

/// The rules matching a disjunct of a matcher for each key, a value of one request field: FROM
/// item `p` joined with the keys, FROM item `keys(key)`, the field being a parameter.
pub(super) struct KeyedRuleScan {
    /// `, <closure> c1 ..`: the closures it joins.
    pub(super) joins: String,
    pub(super) where_clause: String,
    /// Whether it reads the key; otherwise it matches the same rules for every key.
    pub(super) reads_key: bool,
}

/// One of the conditions that a term of a matcher is the OR of, as SQL over rule row `p`.
struct Arm<'expr> {
    sql: String,
    /// What it asks of a rule whatever the row of the enclosing query: the part of it that reads
    /// no correlated request field, if any.
    row_independent: Option<String>,
    comparison: Option<Comparison>,
    /// The role call of a linked comparison.
    role_call: Option<(&'expr FnCallExpr, Key<'g'>)>,
}

/// What an arm asks of request field `request` and rule field `rule`, if that is all it asks.
#[derive(Clone, Copy, PartialEq)]
enum Comparison {
    Equal {
        request: usize,
        rule: usize,
    },
    /// A role call, which also holds when they are equal.
    Linked {
        request: usize,
        rule: usize,
    },
}

impl Bound<'_> {
    /// The scans of `rules`, FROM item `p` of `fields` rule fields, whose union is the rules
    /// matching `root` for a request with `correlated` fields, and the closures each joins
    /// (`, <closure> c1 ..`). One scan unless an OR reads a correlated field.
    pub(super) fn rule_scans(
        &self,
        root: &Expr,
        rules: &str,
        fields: usize,
        correlated: FieldSet,
    ) -> Result<(String, Vec<RuleScan>), Error> {
        // A top-level role call on a correlated request field joins its closure, reflexive rows
        // included, so that the planner can unnest the decision into a join with the rules.
        let mut aliases = (1..).map(|n| format!("c{n}"));
        let (joins, arms): (Vec<_>, Vec<_>) = conjuncts(root)
            .map(|term| match self.role_join(term) {
                Some((call, g, i, _)) if correlated.contains(i) => {
                    let alias = aliases.next().expect("endless aliases");
                    let rows = self.closure_rows(call, g, &alias, None)?;
                    let joined = Arm {
                        sql: rows.where_clause,
                        row_independent: None,
                        comparison: None,
                        role_call: None,
                    };
                    Ok::<_, Error>((
                        Some(format!(", {from}", from = rows.from_clause)),
                        vec![joined],
                    ))
                }
                _ => Ok((None, or_row_dependent(self.arms(term, correlated)?))),
            })
            .process_results(|terms| terms.unzip())?;
        let joins = joins.into_iter().flatten().join("");
        if !(2..=MAX_DISJUNCTS).contains(&arms.iter().map(Vec::len).product()) {
            let terms = arms.iter().map(|arms| or_of(arms)).join(" and ");
            let scan = RuleScan {
                rules: rules.to_owned(),
                where_clause: format!("({terms})"),
            };
            return Ok((joins, vec![scan]));
        }
        let column_definitions = std::iter::once("id bigint".to_owned())
            .chain((0..fields).map(|i| format!("v{i} text")))
            .join(", ");
        let scans = arms
            .iter()
            .map(|arms| arms.iter().map(move |arm| (arm, arms.len() > 1)))
            .multi_cartesian_product()
            .map(|disjunct| {
                let asks_whatever_the_row = disjunct
                    .iter()
                    .any(|(arm, of_many)| *of_many && arm.row_independent.is_some());
                let rules = if asks_whatever_the_row {
                    format!(
                        "unnest(array(select p from {rules} where {row_independent})) \
                         p({column_definitions})",
                        row_independent = disjunct
                            .iter()
                            .filter_map(|(arm, _)| arm.row_independent.as_ref())
                            .join(" and ")
                    )
                } else {
                    rules.to_owned()
                };
                let terms = disjunct.iter().map(|(arm, _)| &arm.sql).join(" and ");
                RuleScan {
                    rules,
                    where_clause: format!("({terms})"),
                }
            })
            .collect();
        Ok((joins, scans))
    }

    /// The arms of matcher term `e`: the terms of an `||` and the two cases of a keyMatch, if `e`
    /// reads a `correlated` request field; otherwise `e` itself.
    fn arms<'expr>(&self, e: &'expr Expr, correlated: FieldSet) -> Result<Vec<Arm<'expr>>, Error> {
        let reads_correlated = |e: &Expr| correlated.iter().any(|i| self.reads(e, i));
        match e {
            Expr::Or(terms, _) if reads_correlated(e) && self.any_of(terms).is_none() => {
                let arms: Vec<Arm> = terms
                    .iter()
                    .map(|term| self.arms(term, correlated))
                    .flatten_ok()
                    .try_collect()?;
                Ok(without_implied(arms))
            }
            _ if reads_correlated(e)
                && let Some((key, pattern)) = key_match_call(e) =>
            {
                let KeyMatch {
                    exact,
                    has_wildcard,
                    prefixed,
                } = KeyMatch::try_new(self, key, pattern)?;
                Ok(vec![
                    Arm {
                        sql: format!("({exact})"),
                        row_independent: None,
                        comparison: self.equal_fields(key, pattern),
                        role_call: None,
                    },
                    Arm {
                        sql: format!("({has_wildcard} and {prefixed})"),
                        row_independent: (!reads_correlated(pattern)).then_some(has_wildcard),
                        comparison: None,
                        role_call: None,
                    },
                ])
            }
            _ => {
                let sql = e.deparse(self)?.into_bool()?;
                let row_independent = (!reads_correlated(e)).then(|| sql.clone());
                let role_join = self.role_join(e);
                let comparison = match (role_join, equality(e)) {
                    (Some((_, _, request, rule)), _) => Some(Comparison::Linked { request, rule }),
                    (None, Some((left, right))) => self.equal_fields(left, right),
                    (None, None) => None,
                };
                Ok(vec![Arm {
                    sql,
                    row_independent,
                    comparison,
                    role_call: role_join.map(|(call, g, ..)| (call, g)),
                }])
            }
        }
    }

    /// The scans whose union is the rules matching `root` for each key, a value of request field
    /// `field`, each a join that an index or a hash serves: an arm reading the field equates it
    /// with a rule field, links the two through a closure, or matches a pattern's prefix. None
    /// if an arm reads it otherwise, or if there are more than MAX_DISJUNCTS scans.
    pub(super) fn keyed_rule_scans(
        &self,
        root: &Expr,
        field: usize,
    ) -> Result<Option<Vec<KeyedRuleScan>>, Error> {
        let mut aliases = (1..).map(|n| format!("c{n}"));
        let terms: Option<Vec<Vec<KeyedRuleScan>>> = conjuncts(root)
            .map(|term| {
                let arms = self.arms(term, FieldSet::from_iter([field]))?;
                let scans: Option<Vec<_>> = arms
                    .iter()
                    .map(|arm| self.keyed_arm_scans(arm, field, &mut aliases))
                    .try_collect()?;
                Ok::<_, Error>(scans.map(|scans| scans.into_iter().flatten().collect_vec()))
            })
            .try_collect()?;
        let scans =
            terms.filter(|terms| terms.iter().map(Vec::len).product::<usize>() <= MAX_DISJUNCTS);
        Ok(scans.map(|terms| {
            terms
                .iter()
                .multi_cartesian_product()
                .map(|disjunct| KeyedRuleScan {
                    joins: disjunct.iter().map(|scan| &scan.joins).join(""),
                    where_clause: disjunct.iter().map(|scan| &scan.where_clause).join(" and "),
                    reads_key: disjunct.iter().any(|scan| scan.reads_key),
                })
                .collect()
        }))
    }

    /// The scans of `arm`, of a term alone, for the keys of request field `field`; None if it
    /// reads the field in a way no join serves.
    fn keyed_arm_scans(
        &self,
        arm: &Arm,
        field: usize,
        aliases: &mut impl Iterator<Item = String>,
    ) -> Result<Option<Vec<KeyedRuleScan>>, Error> {
        let scan = |joins: String, where_clause: String, reads_key| KeyedRuleScan {
            joins,
            where_clause,
            reads_key,
        };
        let scans = match (arm.comparison, &arm.row_independent, arm.role_call) {
            (_, Some(row_independent), _) if *row_independent == arm.sql => {
                vec![scan(String::new(), arm.sql.clone(), false)]
            }
            (Some(Comparison::Equal { request, .. }), ..) if request == field => {
                vec![scan(String::new(), arm.sql.clone(), true)]
            }
            (Some(Comparison::Linked { request, rule }), _, Some((call, g)))
                if request == field && !self.model.is_deep(g) =>
            {
                let alias = aliases.next().expect("endless aliases");
                let rows = self.closure_rows(call, g, &alias, None)?;
                let through_closure = scan(
                    format!(", {from}", from = rows.from_clause),
                    rows.where_clause,
                    true,
                );
                // Equal fields are linked, whether or not the closure holds their reflexive row.
                let request = Operand::R(request).deparse(self)?.sql;
                let itself = scan(String::new(), format!("(p.v{rule} = {request})"), true);
                vec![through_closure, itself]
            }
            // keyMatch's pattern with `*`, which asks for it whatever the key.
            (None, Some(_), _) => vec![scan(String::new(), arm.sql.clone(), true)],
            _ => return Ok(None),
        };
        Ok(Some(scans))
    }

    /// The comparison of `left == right` when one is a request field and the other a rule field.
    fn equal_fields(&self, left: &Expr, right: &Expr) -> Option<Comparison> {
        match (self.resolve(left)?, self.resolve(right)?) {
            (Operand::R(request), Operand::P(rule)) | (Operand::P(rule), Operand::R(request)) => {
                Some(Comparison::Equal { request, rule })
            }
            _ => None,
        }
    }
}

/// `arms` of an OR without those another arm implies: fields that are equal are linked, and an
/// OR with both would keep the rule field off its index.
fn without_implied(arms: Vec<Arm<'_>>) -> Vec<Arm<'_>> {
    let linked = arms
        .iter()
        .filter_map(|arm| match arm.comparison {
            Some(Comparison::Linked { request, rule }) => Some(Comparison::Equal { request, rule }),
            _ => None,
        })
        .collect_vec();
    arms.into_iter()
        .filter(|arm| !arm.comparison.is_some_and(|equal| linked.contains(&equal)))
        .collect()
}

/// The OR of `arms`.
fn or_of(arms: &[Arm]) -> String {
    match arms {
        [arm] => arm.sql.clone(),
        arms => format!(
            "({arms})",
            arms = arms.iter().map(|arm| &arm.sql).join(" or ")
        ),
    }
}

/// `arms` with those that only read the row as one arm, their OR.
fn or_row_dependent(arms: Vec<Arm<'_>>) -> Vec<Arm<'_>> {
    let (row_dependent, others): (Vec<_>, Vec<_>) = arms
        .into_iter()
        .partition(|arm| arm.row_independent.is_none());
    let or = (!row_dependent.is_empty()).then(|| Arm {
        sql: or_of(&row_dependent),
        row_independent: None,
        comparison: None,
        role_call: None,
    });
    or.into_iter().chain(others).collect()
}

#[cfg(test)]
mod tests {
    use crate::matcher::FieldSet;
    use crate::model::Context;
    use crate::model::tests::{RBAC_DOM, compile};

    #[test]
    fn drops_alternatives_a_role_call_implies() {
        let either = compile(
            &RBAC_DOM.replace(
                "g2(r.obj, p.obj)",
                "(keyMatch(r.obj, p.obj) || g2(r.obj, p.obj))",
            ),
            10,
            None,
        )
        .unwrap();
        let decision_query = either.decision_query(Context::default(), FieldSet::ALL);
        assert!(
            decision_query.contains("p.v2 = any (array(select $3")
                && !decision_query.contains("$3 = p.v2"),
            "{decision_query}"
        );
    }
}
