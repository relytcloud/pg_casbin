//! Rules: closure maintenance, the change trigger, and Casbin-style rule management.

use crate::catalog::{load_compiled, privileged, OrError};
use crate::compile::{closure_rebuild, subject_levels, Compiled};
use crate::model::Effect;
use pgrx::prelude::*;
use pgrx::spi::SpiClient;
use pgrx::datum::DatumWithOid;

const FIELDS: usize = 6;

type Rule = [String; FIELDS];

pub fn rebuild_closure(client: &mut SpiClient, model: &str, c: &Compiled) {
    let key = format!("pg_rbac:{model}");
    client.update("select pg_advisory_xact_lock(hashtext($1))", None, &[key.as_str().into()]).or_error();
    for (g, _) in c.role_types() {
        for sql in closure_rebuild(model, c, &g) {
            client.update(sql.as_str(), None, &[]).or_error();
        }
    }
    if c.effect == Effect::SubjectPriority {
        for sql in subject_levels(model, c) {
            client.update(sql.as_str(), None, &[]).or_error();
        }
    }
    client.update("select pg_notify('rbac_policy', $1)", None, &[model.into()]).or_error();
}

/// Models touched by a statement on rbac.rule itself, read from its transition tables.
fn changed_models(trigger: &PgTrigger) -> Vec<String> {
    Spi::connect(|client| {
        unsafe {
            pg_sys::SPI_register_trigger_data(
                trigger.trigger_data() as *const pg_sys::TriggerData as *mut pg_sys::TriggerData,
            );
        }
        let tables = [trigger.new_transition_table_name(), trigger.old_transition_table_name()];
        let sources: Vec<String> = tables
            .into_iter()
            .filter_map(|t| t.or_error())
            .map(|t| format!("select model from {t}"))
            .collect();
        let query = if sources.is_empty() {
            "select name from rbac.model".to_owned()
        } else {
            format!("select distinct model from ({}) s", sources.join(" union all "))
        };
        client
            .select(query.as_str(), None, &[])?
            .map(|row| row.get::<String>(1).map(Option::unwrap_or_default))
            .collect::<Result<Vec<_>, _>>()
    })
    .or_error()
}

#[pg_trigger]
fn rule_changed<'a>(
    trigger: &'a PgTrigger<'a>,
) -> Result<Option<PgHeapTuple<'a, AllocatedByPostgres>>, PgTriggerError> {
    let mut models = trigger.extra_args()?;
    if models.is_empty() {
        models = privileged(|| changed_models(trigger));
    }
    privileged(|| {
        Spi::connect_mut(|client| {
            for m in &models {
                if let Some(c) = load_compiled(client, m) {
                    rebuild_closure(client, m, &c);
                }
            }
        })
    });
    Ok(None)
}

/// Policy types (`p`, `p2`, ...) or role definitions (`g`, `g2`, ...).
#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Policy,
    Role,
}

/// The model's rule type `ptype` of the given kind, with its arity.
fn arity(c: &Compiled, model: &str, ptype: &str, kind: Kind) -> usize {
    let is_role = c.role(ptype).is_some();
    match c.arity(ptype) {
        Some(n) if is_role == (kind == Kind::Role) => n,
        Some(_) if is_role => error!("{ptype} is a role definition of model \"{model}\", not a policy type"),
        Some(_) => error!("{ptype} is a policy type of model \"{model}\", not a role definition"),
        None => error!("model \"{model}\" has no rule type \"{ptype}\""),
    }
}

fn to_rule(values: &[Option<String>], ptype: &str, arity: usize) -> Rule {
    if values.is_empty() || values.len() > arity {
        error!("{ptype} rules take 1 to {arity} fields, got {}", values.len());
    }
    let mut r: Rule = Default::default();
    for (i, v) in values.iter().enumerate() {
        r[i] = v.clone().unwrap_or_else(|| error!("rule fields must not be NULL"));
    }
    r
}

const MATCH: &str = "model = $1 and ptype = $2 and v0 = $3 and v1 = $4 and v2 = $5 and v3 = $6 and v4 = $7 and v5 = $8";

fn args<'a>(model: &'a str, ptype: &'a str, r: &'a Rule) -> Vec<DatumWithOid<'a>> {
    let mut a: Vec<DatumWithOid> = vec![model.into(), ptype.into()];
    a.extend(r.iter().map(|v| v.as_str().into()));
    a
}

fn exists(client: &SpiClient, model: &str, ptype: &str, r: &Rule) -> bool {
    !client
        .select(format!("select 1 from rbac.rule where {MATCH}").as_str(), Some(1), &args(model, ptype, r))
        .or_error()
        .is_empty()
}

fn compiled(client: &SpiClient, model: &str) -> Compiled {
    load_compiled(client, model).unwrap_or_else(|| error!("model \"{model}\" does not exist"))
}

/// Adds all rules, or none if any already exists (Casbin's AddPolicies).
pub fn add(model: &str, ptype: &str, kind: Kind, rules: &[Vec<Option<String>>]) -> bool {
    privileged(|| {
        Spi::connect_mut(|client| {
            let n = arity(&compiled(client, model), model, ptype, kind);
            let mut batch: Vec<Rule> = vec![];
            for r in rules.iter().map(|r| to_rule(r, ptype, n)) {
                if exists(client, model, ptype, &r) || batch.contains(&r) {
                    return false;
                }
                batch.push(r);
            }
            let mut cols: Vec<Vec<String>> = vec![vec![]; FIELDS];
            for r in &batch {
                for (i, v) in r.iter().enumerate() {
                    cols[i].push(v.clone());
                }
            }
            let mut a: Vec<DatumWithOid> = vec![model.into(), ptype.into()];
            a.extend(cols.into_iter().map(DatumWithOid::from));
            client
                .update(
                    "insert into rbac.rule (model, ptype, v0, v1, v2, v3, v4, v5) \
                     select $1, $2, * from unnest($3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[])",
                    None,
                    &a,
                )
                .or_error();
            true
        })
    })
}

/// Removes all rules, or none if any does not exist (Casbin's RemovePolicies).
pub fn remove(model: &str, ptype: &str, kind: Kind, rules: &[Vec<Option<String>>]) -> bool {
    privileged(|| {
        Spi::connect_mut(|client| {
            let n = arity(&compiled(client, model), model, ptype, kind);
            let rules: Vec<Rule> = rules.iter().map(|r| to_rule(r, ptype, n)).collect();
            if !rules.iter().all(|r| exists(client, model, ptype, r)) {
                return false;
            }
            for r in &rules {
                client
                    .update(format!("delete from rbac.rule where {MATCH}").as_str(), None, &args(model, ptype, r))
                    .or_error();
            }
            true
        })
    })
}

/// Removes rules whose fields from `field_index` on equal `values`; '' matches anything
/// (Casbin's RemoveFilteredPolicy).
pub fn remove_filtered(model: &str, ptype: &str, kind: Kind, field_index: i32, values: &[Option<String>]) -> bool {
    privileged(|| {
        Spi::connect_mut(|client| {
            let n = arity(&compiled(client, model), model, ptype, kind);
            let start = usize::try_from(field_index).unwrap_or(usize::MAX);
            if values.is_empty() || start.saturating_add(values.len()) > n {
                error!("field_index {field_index} with {} values is out of range for {ptype} ({n} fields)", values.len());
            }
            let mut a: Vec<DatumWithOid> = vec![model.into(), ptype.into()];
            let mut conds = vec!["model = $1".to_owned(), "ptype = $2".to_owned()];
            for (i, v) in values.iter().enumerate() {
                let v = v.as_deref().unwrap_or_else(|| error!("field values must not be NULL"));
                if !v.is_empty() {
                    a.push(v.into());
                    conds.push(format!("v{} = ${}", start + i, a.len()));
                }
            }
            let sql = format!("delete from rbac.rule where {} returning 1", conds.join(" and "));
            !client.update(sql.as_str(), None, &a).or_error().is_empty()
        })
    })
}

/// Replaces `old` with `new`; false if `old` is missing or `new` already exists.
pub fn update(model: &str, ptype: &str, kind: Kind, old: &[Option<String>], new: &[Option<String>]) -> bool {
    privileged(|| {
        Spi::connect_mut(|client| {
            let n = arity(&compiled(client, model), model, ptype, kind);
            let (old, new) = (to_rule(old, ptype, n), to_rule(new, ptype, n));
            if !exists(client, model, ptype, &old) || exists(client, model, ptype, &new) {
                return false;
            }
            let mut a = args(model, ptype, &old);
            a.extend(new.iter().map(|v| DatumWithOid::from(v.as_str())));
            client
                .update(
                    format!(
                        "update rbac.rule set v0 = $9, v1 = $10, v2 = $11, v3 = $12, v4 = $13, v5 = $14 where {MATCH}"
                    )
                    .as_str(),
                    None,
                    &a,
                )
                .or_error();
            true
        })
    })
}

/// Whether the rule is stored; runs with the caller's privileges.
pub fn has(model: &str, ptype: &str, kind: Kind, rule: &[Option<String>]) -> bool {
    Spi::connect(|client| {
        let n = arity(&compiled(client, model), model, ptype, kind);
        exists(client, model, ptype, &to_rule(rule, ptype, n))
    })
}
