//! The default decision of a request field: that of its values no rule names, which is the same
//! for all of them. A check of many rows then decides the named values alone, once, and the
//! exceptions among them tell a row's decision.

use super::candidates::list_query;
use super::{Bound, Deparse, Error, MAX_DISJUNCTS, Operand, RuleScan, parse};
use crate::model::{Effect, Key, Matcher, Model};
use itertools::Itertools;
use rhai::Expr;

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

/// The rules matching a value that no rule names, as disjuncts of conditions on a rule row `p`.
#[derive(Default)]
struct Unnamed {
    /// Those matching every such value.
    always: Vec<String>,
    /// Those matching some.
    varying: Vec<String>,
}

impl Unnamed {
    fn and(self, other: Unnamed) -> Unnamed {
        let both = |a: &[String], b: &[String]| {
            a.iter()
                .cartesian_product(b)
                .map(|(a, b)| format!("{a} and {b}"))
                .collect_vec()
        };
        Unnamed {
            varying: [
                both(&self.varying, &other.always),
                both(&self.varying, &other.varying),
                both(&self.always, &other.varying),
            ]
            .concat(),
            always: both(&self.always, &other.always),
        }
    }

    fn or(self, other: Unnamed) -> Unnamed {
        Unnamed {
            always: [self.always, other.always].concat(),
            varying: [self.varying, other.varying].concat(),
        }
    }

    fn len(&self) -> usize {
        self.always.len() + self.varying.len()
    }
}

/// `exists`-ready OR of `disjuncts`; None if there are none.
fn or_of(disjuncts: &[String]) -> Option<String> {
    (!disjuncts.is_empty()).then(|| disjuncts.iter().map(|d| format!("({d})")).join(" or "))
}

impl Bound<'_> {
    /// The rules for which `e` holds of a value of request field `field` that no rule names and
    /// that starts with `prefix`. None if `e` reads the field other than by naming values or by
    /// keyMatch, or has more than MAX_DISJUNCTS.
    fn unnamed(&self, e: &Expr, field: usize, prefix: &str) -> Result<Option<Unnamed>, Error> {
        if !self.reads(e, field) {
            return Ok(Some(Unnamed {
                always: vec![e.deparse(self)?.into_bool()?],
                ..Unnamed::default()
            }));
        }
        let fold = |terms: &[Expr], unit: Unnamed, combine: fn(Unnamed, Unnamed) -> Unnamed| {
            terms.iter().try_fold(Some(unit), |acc, term| {
                let (Some(acc), Some(next)) = (acc, self.unnamed(term, field, prefix)?) else {
                    return Ok(None);
                };
                Ok::<_, Error>(Some(combine(acc, next)).filter(|u| u.len() <= MAX_DISJUNCTS))
            })
        };
        match e {
            Expr::And(terms, _) => {
                let unit = Unnamed {
                    always: vec!["true".into()],
                    ..Unnamed::default()
                };
                fold(terms, unit, Unnamed::and)
            }
            Expr::Or(terms, _) => fold(terms, Unnamed::default(), Unnamed::or),
            Expr::FnCall(call, _)
                if call.name == "keyMatch"
                    && call.op_token.is_none()
                    && let [key, pattern] = &call.args[..]
                    && self.resolve(key) == Some(Operand::R(field))
                    && let Some(pattern @ Operand::P(_)) = self.resolve(pattern) =>
            {
                // The pattern itself names a value; before its `*` it matches what starts so.
                let pattern = pattern.deparse(self)?.sql;
                let has_wildcard = format!("strpos({pattern}, '*') > 0");
                let before = format!("left({pattern}, strpos({pattern}, '*') - 1)");
                Ok(Some(Unnamed {
                    always: vec![format!(
                        "{has_wildcard} and starts_with({prefix}, {before})"
                    )],
                    varying: vec![format!(
                        "{has_wildcard} and starts_with({before}, {prefix}) \
                         and length({before}) > length({prefix})"
                    )],
                }))
            }
            // Naming values, it holds of none of these.
            _ => Ok(self
                .atom_disjuncts(e, field)?
                .iter()
                .all(|disjunct| disjunct.value.is_some())
                .then(Unnamed::default)),
        }
    }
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
        let bound = Bound {
            model: self,
            r: m.r,
            p: m.p,
        };
        let root = parse(&m.expr)?;
        let prefix = format!("${n}", n = self.requests[m.r.unwrap_or_default()].len() + 1);
        let (Some(unnamed), Some(disjuncts)) = (
            bound.unnamed(&root, field, &prefix)?,
            bound.disjuncts(&root, field)?,
        ) else {
            return Ok(None);
        };
        let from = self.rules_from_item(rules);
        let listed = disjuncts
            .into_iter()
            .filter(|disjunct| disjunct.value.is_some())
            .collect_vec();
        let default_scan = RuleScan {
            rules: from.clone(),
            where_clause: format!(
                "({matching})",
                matching = or_of(&unnamed.always).unwrap_or_else(|| "false".into())
            ),
        };
        Ok(Some(ExceptionQueries {
            named_query: (!listed.is_empty()).then(|| list_query(&listed, &from, "")),
            default_decision_query: format!(
                "select {decision}",
                decision = self.decision(effect, rules, "", &[default_scan])
            ),
            varying_condition: or_of(&unnamed.varying)
                .map(|varying| format!("exists (select 1 from {from} where {varying})")),
        }))
    }
}
