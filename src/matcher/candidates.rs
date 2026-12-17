//! Candidates of a request field, listed from the rules by a matcher's disjunctive normal form:
//! each disjunct names the values it allows the field, or allows any.

use super::{Bound, Deparse, Error, MAX_DISJUNCTS, Operand, equality, key_match_call};
use crate::model::{Effect, Field, Key, Matcher, Model};
use itertools::Itertools;
use rhai::Expr;

/// What `Model::compile_candidates_query` lists.
#[derive(Clone)]
pub struct CandidateQueries {
    /// `select v from ...`: the candidates, a superset of the values allowed unless
    /// `open_condition`.
    pub list_query: String,
    /// A condition that holds when values not in `list_query` may be allowed.
    pub open_condition: Option<String>,
    /// Whether `list_query` lists the values allowed and no others.
    pub exact: bool,
}

/// A disjunct of a matcher's disjunctive normal form, as conditions on a rule row `p`.
#[derive(Clone, Default)]
pub(super) struct Disjunct {
    /// The value it allows the listed field, if it names one; otherwise any.
    pub(super) value: Option<Value>,
    pub(super) terms: Vec<String>,
    /// The patterns whose `*` lets it allow any value, by keyMatch.
    pub(super) wildcard_patterns: Vec<String>,
    /// Whether it may hold where the matcher does not.
    pub(super) lossy: bool,
}

/// A value of the listed field: `sql` over `p` and the closure rows of `from_clause`, if any,
/// which `where_clause` selects.
#[derive(Clone)]
pub(super) struct Value {
    sql: String,
    from_clause: Option<String>,
    where_clause: Option<String>,
}

impl Disjunct {
    /// Both `self` and `other`: the value of either, as the other only narrows it.
    fn and(&self, other: &Disjunct) -> Disjunct {
        Disjunct {
            value: self.value.clone().or_else(|| other.value.clone()),
            terms: self.terms.iter().chain(&other.terms).cloned().collect(),
            wildcard_patterns: self
                .wildcard_patterns
                .iter()
                .chain(&other.wildcard_patterns)
                .cloned()
                .collect(),
            lossy: self.lossy || other.lossy || (self.value.is_some() && other.value.is_some()),
        }
    }
}

impl Bound<'_> {
    /// The disjunctive normal form of `e` for a rule row `p`: each disjunct names the values of
    /// request field `field` it allows, or allows any. Terms reading the field in other ways are
    /// taken as true, so a disjunct may be lossy. None if there are more than MAX_DISJUNCTS.
    pub(super) fn disjuncts(&self, e: &Expr, field: usize) -> Result<Option<Vec<Disjunct>>, Error> {
        if !self.reads(e, field) {
            return Ok(Some(vec![Disjunct {
                terms: vec![e.deparse(self)?.into_bool()?],
                ..Disjunct::default()
            }]));
        }
        // Each step gives up (None) once there are too many, skipping the remaining terms.
        let step = |acc: Option<Vec<Disjunct>>,
                    x: &Expr,
                    combine: fn(Vec<Disjunct>, Vec<Disjunct>) -> Vec<Disjunct>| {
            let Some(acc) = acc else {
                return Ok(None);
            };
            let disjuncts = self.disjuncts(x, field)?.map(|next| combine(acc, next));
            Ok::<_, Error>(disjuncts.filter(|disjuncts| disjuncts.len() <= MAX_DISJUNCTS))
        };
        let disjuncts = match e {
            Expr::And(terms, _) => {
                terms
                    .iter()
                    .try_fold(Some(vec![Disjunct::default()]), |acc, x| {
                        step(acc, x, |acc, next| {
                            acc.iter()
                                .cartesian_product(&next)
                                .map(|(a, b)| a.and(b))
                                .collect()
                        })
                    })?
            }
            Expr::Or(terms, _) => terms.iter().try_fold(Some(vec![]), |acc, x| {
                step(acc, x, |acc, next| acc.into_iter().chain(next).collect())
            })?,
            _ => Some(self.atom_disjuncts(e, field)?),
        };
        Ok(disjuncts.filter(|disjuncts| disjuncts.len() <= MAX_DISJUNCTS))
    }

    /// `disjuncts` of an atom, a term that is no `&&` or `||`, reading request field `field`.
    fn atom_disjuncts(&self, e: &Expr, field: usize) -> Result<Vec<Disjunct>, Error> {
        let listed =
            |sql: String, from_clause: Option<String>, where_clause: Option<String>| Disjunct {
                value: Some(Value {
                    sql,
                    from_clause,
                    where_clause,
                }),
                ..Disjunct::default()
            };
        if let Some((call, g, i, j)) = self.role_join(e)
            && i == field
        {
            // Its other arguments must not read the field, which is NULL here.
            let arg = usize::from(self.resolve(&call.args[0]) != Some(Operand::R(field)));
            if !call
                .args
                .iter()
                .enumerate()
                .any(|(k, a)| k != arg && self.reads(a, field))
            {
                let rows = self.closure_rows(call, g, "c", Some(arg))?;
                let value = if arg == 0 { rows.member } else { rows.role };
                // The closure holds reflexive rows for the rule fields of top-level calls only.
                let reflexive = self
                    .p
                    .is_some_and(|p| self.model.reflexive_columns(g).contains(&(p, j)));
                let through_closure =
                    listed(value, Some(rows.from_clause), Some(rows.where_clause));
                let itself = (!reflexive).then(|| listed(format!("p.v{j}"), None, None));
                return Ok(std::iter::once(through_closure).chain(itself).collect());
            }
        } else if let Some((left, right)) = equality(e)
            && let (Some(Operand::R(i)), Some(o @ Operand::P(_)))
            | (Some(o @ Operand::P(_)), Some(Operand::R(i))) =
                (self.resolve(left), self.resolve(right))
            && i == field
        {
            return Ok(vec![listed(o.deparse(self)?.sql, None, None)]);
        } else if let Some((key, pattern)) = key_match_call(e)
            && self.resolve(key) == Some(Operand::R(field))
            && let Some(o @ Operand::P(_)) = self.resolve(pattern)
        {
            // A pattern without `*` names its key; one with may match any.
            let pattern_sql = o.deparse(self)?.sql;
            let (exact, wildcard) = (
                format!("strpos({pattern_sql}, '*') = 0"),
                format!("strpos({pattern_sql}, '*') > 0"),
            );
            return Ok(vec![
                listed(pattern_sql.clone(), None, Some(exact)),
                Disjunct {
                    terms: vec![wildcard],
                    wildcard_patterns: vec![pattern_sql],
                    ..Disjunct::default()
                },
            ]);
        }
        Ok(vec![Disjunct {
            lossy: true,
            ..Disjunct::default()
        }])
    }
}

/// The AND of `terms`.
pub(super) fn where_clause(mut terms: impl Iterator<Item = impl std::fmt::Display>) -> String {
    let conditions = terms.join(" and ");
    if conditions.is_empty() {
        "true".into()
    } else {
        conditions
    }
}

/// `select v ..`: the values that `listed` disjuncts name, over the rules of FROM item `from` for
/// which `condition` holds (`<condition> and `, or empty).
pub(super) fn list_query(listed: &[Disjunct], from: &str, condition: &str) -> String {
    // The list is read when it is short, or up to a limit to learn whether it is: closure
    // rows are looked up per rule, which OFFSET 0 keeps the planner to, rather than joined.
    listed
        .iter()
        .map(|a| {
            let v = a.value.as_ref().expect("a listed disjunct");
            match &v.from_clause {
                Some(closure_rows) => format!(
                    "select listed.v from {from} cross join lateral (select {value} as v \
                     from {closure_rows} where {closure_conditions} offset 0) listed \
                     where {condition}{conditions}",
                    value = v.sql,
                    closure_conditions = where_clause(v.where_clause.iter()),
                    conditions = where_clause(a.terms.iter())
                ),
                None => format!(
                    "select {value} from {from} where {condition}{conditions}",
                    value = v.sql,
                    conditions = where_clause(v.where_clause.iter().chain(&a.terms))
                ),
            }
        })
        .join(" union all ")
}

impl Model {
    /// The values of request field `field` that matcher `m` with `effect` may allow over the rules
    /// of policy definition `rules`, given the other request fields as $1..$n: a superset of those
    /// `compile_decision_query` allows unless `open_condition` holds. None if the rules cannot name
    /// them.
    pub(crate) fn compile_candidates_query(
        &self,
        m: &Matcher,
        effect: Effect,
        rules: Option<Key<'p'>>,
        field: usize,
    ) -> Result<Option<CandidateQueries>, Error> {
        if rules.is_none() || effect == Effect::DenyOverride {
            return Ok(None);
        }
        let Some(disjuncts) = self.bound(m).disjuncts(&m.root, field)? else {
            return Ok(None);
        };
        let (listed, open): (Vec<Disjunct>, Vec<Disjunct>) =
            disjuncts.into_iter().partition(|a| a.value.is_some());
        if listed.is_empty() || open.iter().any(|a| a.terms.is_empty()) {
            return Ok(None);
        }
        let allow_condition = self
            .rule_column(rules, &Field::Eft)
            .map_or_else(String::new, |eft| format!("{eft} = 'allow' and "));
        let from = self.rules_from_item(rules);
        let list_query = list_query(&listed, &from, &allow_condition);
        let open_condition = (!open.is_empty()).then(|| {
            format!(
                "exists (select 1 from {from} where {allow_condition}({disjuncts}))",
                disjuncts = open
                    .iter()
                    .map(|a| format!("({conditions})", conditions = where_clause(a.terms.iter())))
                    .join(" or ")
            )
        });
        let exact = effect == Effect::Allow && open.is_empty() && !listed.iter().any(|a| a.lossy);
        Ok(Some(CandidateQueries {
            list_query,
            open_condition,
            exact,
        }))
    }
}

#[cfg(test)]
mod tests {
    use crate::model::tests::{RBAC_DOM, compile};
    use crate::model::{Context, Model};

    #[test]
    fn lists_candidates_of_fields_read_by_rule_comparisons() {
        let c = compile(RBAC_DOM, 10, None).unwrap();
        let candidates = |m: &Model, field| m.field_queries(Context::default(), field).candidates;
        // r.obj through g2's closure and r.sub through g's in domain $2; only allow rules can
        // allow. r.dom is listed by its equality; g, where it is the domain, is taken as true.
        let obj = candidates(&c, 2).unwrap();
        let obj = &obj.list_query;
        assert!(
            obj.starts_with("select listed.v from") && obj.contains("select c.member as v from"),
            "{obj}"
        );
        assert!(
            obj.contains("c.role = p.v2") && obj.contains("p.v4 = 'allow'"),
            "{obj}"
        );
        let dom = candidates(&c, 1).unwrap();
        let dom = &dom.list_query;
        assert!(dom.starts_with("select p.v1 from"), "{dom}");
        assert!(candidates(&c, 0).unwrap().list_query.contains("c.dom = $2"));
        // The lists are the values allowed when only allow rules decide, except r.dom's.
        assert!((0..3).all(|field| !candidates(&c, field).unwrap().exact));
        let allow = compile(
            &RBAC_DOM.replace(" && !some(where (p.eft == deny))", ""),
            10,
            None,
        )
        .unwrap();
        let exact = |field| candidates(&allow, field).unwrap().exact;
        assert!(exact(0) && !exact(1) && exact(2));
        // In g(r.sub, p.sub, r.sub) the domain would compare with the listed field, NULL there.
        let own_domain = compile(
            &RBAC_DOM.replace("g(r.sub, p.sub, r.dom)", "g(r.sub, p.sub, r.sub)"),
            10,
            None,
        )
        .unwrap();
        assert!(candidates(&own_domain, 0).is_none());
        // keyMatch lists a pattern without `*`; one with may allow any key.
        let keys = compile(
            &RBAC_DOM.replace("g2(r.obj, p.obj)", "keyMatch(r.obj, p.obj)"),
            10,
            None,
        )
        .unwrap();
        let obj = candidates(&keys, 2).unwrap();
        assert!(
            obj.list_query.contains("strpos(p.v2, '*') = 0"),
            "{list_query}",
            list_query = obj.list_query
        );
        assert!(
            obj.open_condition
                .as_deref()
                .unwrap()
                .contains("strpos(p.v2, '*') > 0"),
            "{:?}",
            obj.open_condition
        );
        // Each alternative of a disjunction lists its values, or opens the list when it names
        // none: the parent's alternative, when a rule matches it.
        let or = compile(
            &RBAC_DOM
                .replace("r = sub, dom, obj, act", "r = sub, dom, obj, act, parent")
                .replace(
                    "g2(r.obj, p.obj)",
                    "(r.obj == p.obj || g2(r.obj, p.obj) || (r.parent != \"\" && g2(r.parent, p.obj)))",
                ),
            10,
            None,
        )
        .unwrap();
        let obj = candidates(&or, 2).unwrap();
        assert!(
            obj.list_query.starts_with("select p.v2 from")
                && obj.list_query.contains(" union all select listed.v from"),
            "{list_query}",
            list_query = obj.list_query
        );
        let open = obj.open_condition.as_deref().unwrap();
        assert!(
            open.contains("($5 <> '')") && !open.contains("$3"),
            "{open}"
        );
        // An alternative reading the field other than by naming values may allow any value once
        // a rule matches the rest of the matcher.
        let any = compile(
            &RBAC_DOM.replace("g2(r.obj, p.obj)", "(g2(r.obj, p.obj) || r.obj != \"x\")"),
            10,
            None,
        )
        .unwrap();
        let open = candidates(&any, 2).unwrap().open_condition.clone().unwrap();
        assert!(
            open.contains("($4 = p.v3)") && !open.contains("$3"),
            "{open}"
        );
        // Without a deny, a deny-override model allows what no rule names.
        let deny = compile(
            &RBAC_DOM.replace(
                "some(where (p.eft == allow)) && !some(where (p.eft == deny))",
                "!some(where (p.eft == deny))",
            ),
            10,
            None,
        )
        .unwrap();
        assert!(candidates(&deny, 2).is_none());
    }
}
