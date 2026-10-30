//! The decision for a request: the matcher over the p rules, combined by the policy effect.

use crate::matcher;
use crate::model::{Effect, Model, rule_columns};
use crate::pg::Quote;

impl Model {
    /// The decision for request fields $1..$n as one boolean expression: what casbin.enforce()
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
                        "coalesce((select l.level from casbin.subject_level l \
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
