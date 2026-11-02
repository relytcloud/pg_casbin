//! pgcasbin.enforce: the decision for a request, the matcher over the p rules combined by the policy effect.

use crate::EXTSCHEMA;
use crate::Error;
use crate::matcher;
use crate::model::{Effect, Model, rule_columns};
use crate::pg::OrPgError;
use crate::pg::Quote;
use pgrx::FromDatum;
use pgrx::prelude::*;

impl Model {
    /// The decision for request fields $1..$n as one boolean expression: what pgcasbin.enforce()
    /// evaluates, and what the planner hook inlines in its place.
    pub(crate) fn enforce_expr(&self) -> Result<String, matcher::Error> {
        let matched = self.rule_condition()?;
        // The p rules, or a single all-empty allow rule when there are none: with no p rules
        // casbin-rs evaluates the matcher once against an empty rule.
        let p = self.rule_leaf_name("p");
        let eft = self.policy.iter().position(|f| f == "eft");
        let rows = format!(
            "(select id, {} from {p} union all select null::bigint, {} where not exists (select 1 from {p})) p",
            rule_columns(", ", |i| format!("v{i}")),
            rule_columns(", ", |i| if Some(i) == eft {
                "'allow'".into()
            } else {
                "''".into()
            }),
        );
        let field = |name: &str| {
            self.policy
                .iter()
                .position(|f| f == name)
                .map(|i| format!("p.v{i}"))
        };
        let matching = |eft_value: &str| match field("eft") {
            Some(e) => format!(
                "exists (select 1 from {rows} where {e} = {} and {matched})",
                eft_value.quoted()
            ),
            None => format!("exists (select 1 from {rows} where {matched})"),
        };
        Ok(match (self.effect, field("eft")) {
            (Effect::DenyOverride, Some(_)) => format!("not {}", matching("deny")),
            (Effect::DenyOverride, None) => "true".into(),
            (Effect::AllowAndNotDeny, Some(_)) => {
                format!("{} and not {}", matching("allow"), matching("deny"))
            }
            (Effect::Priority | Effect::SubjectPriority, Some(eft)) => {
                let mut keys = vec![];
                if let Some(pr) = field("priority") {
                    keys.push(format!("nullif({pr}, '')::int nulls last"));
                }
                if self.effect == Effect::SubjectPriority {
                    let dom = field("dom").unwrap_or_else(|| "''".into());
                    keys.push(format!(
                        "coalesce((select l.level from {EXTSCHEMA}.subject_level l \
                         where l.model = {} and l.dom = {dom} and l.name = p.v0), 0) desc",
                        self.name.quoted()
                    ));
                }
                keys.push("p.id".into());
                format!(
                    "coalesce((select {eft} = 'allow' from {rows} where {eft} in ('allow', 'deny') \
                     and {matched} order by {} limit 1), false)",
                    keys.join(", ")
                )
            }
            _ => matching("allow"),
        })
    }
}

/// `pgcasbin.enforce(request text[], model text default 'default') returns bool`.
///
/// Planner hook should rewrite this UDF to inline SQL. But we leave this per-row implementation as fallback.
#[pg_extern(stable, parallel_safe, cost = 1000)]
fn enforce(request: Option<Array<&str>>, model: default!(Option<&str>, "'default'")) -> bool {
    let (Some(request), Some(model)) = (request, model) else {
        return false;
    };
    let array = request.into_array_type();
    // SAFETY: `array` is the detoasted argument, valid for this call.
    let (ndim, values) = unsafe {
        (
            (*array).ndim,
            Vec::<Option<String>>::from_datum(pg_sys::Datum::from(array), false),
        )
    };
    (ndim <= 1)
        .ok_or(Error::MultidimensionalRequest)
        .or_pg_error();
    let Some(Some(values)) = values.map(|values| values.into_iter().collect::<Option<Vec<_>>>())
    else {
        return false;
    };
    let vals: Vec<&str> = values.iter().map(String::as_str).collect();
    crate::pg::privileged(|| {
        let m = Model::cached(model)
            .ok_or_else(|| Error::ModelNotFound(model.to_owned()))
            .or_pg_error();
        (vals.len() == m.request.len())
            .ok_or_else(|| Error::RequestFields {
                model: model.to_owned(),
                expected: m.request.len(),
                got: vals.len(),
            })
            .or_pg_error();
        m.enforce(&vals)
    })
}
