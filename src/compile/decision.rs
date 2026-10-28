//! The decision for a request: the matcher over the p rules, combined by the policy effect.

use super::matcher::{self, Translator};
use super::{quote, rule_leaf, Compiled};
use crate::model::Effect;

/// The decision for request fields $1..$n as one boolean expression.
pub(super) fn expr(model: &str, c: &Compiled) -> Result<String, String> {
    let ast = matcher::parse(&c.matcher)?;
    let matched = Translator { model, c }.condition(matcher::root(&ast))?;
    let rows = rows(model, c);
    let field = |name: &str| c.policy().iter().position(|f| f == name).map(|i| format!("p.v{i}"));
    let matching = |eft_value: &str| match field("eft") {
        Some(e) => format!("exists (select 1 from {rows} where {e} = {} and {matched})", quote(eft_value)),
        None => format!("exists (select 1 from {rows} where {matched})"),
    };
    Ok(match (c.effect, field("eft")) {
        (Effect::DenyOverride, Some(_)) => format!("not {}", matching("deny")),
        (Effect::DenyOverride, None) => "true".into(),
        (Effect::AllowAndNotDeny, Some(_)) => format!("{} and not {}", matching("allow"), matching("deny")),
        (Effect::Priority | Effect::SubjectPriority, Some(eft)) => {
            let mut keys = vec![];
            if let Some(pr) = field("priority") {
                keys.push(format!("nullif({pr}, '')::int nulls last"));
            }
            if c.effect == Effect::SubjectPriority {
                let dom = field("dom").unwrap_or_else(|| "''".into());
                keys.push(format!(
                    "coalesce((select l.level from rbac.subject_level l \
                     where l.model = {} and l.dom = {dom} and l.name = p.v0), 0) desc",
                    quote(model)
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

/// The p rules, or a single all-empty allow rule when there are none: with no p rules
/// casbin-rs evaluates the matcher once against an empty rule.
fn rows(model: &str, c: &Compiled) -> String {
    let p = rule_leaf(model, "p");
    let eft = c.policy().iter().position(|f| f == "eft");
    let empty: Vec<&str> = (0..6).map(|i| if Some(i) == eft { "'allow'" } else { "''" }).collect();
    format!(
        "(select id, v0, v1, v2, v3, v4, v5 from {p} \
         union all select null::bigint, {} where not exists (select 1 from {p})) p",
        empty.join(", ")
    )
}
