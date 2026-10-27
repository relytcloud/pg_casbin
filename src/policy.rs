//! Rule changes: closure maintenance, change trigger, and Casbin CSV import/export.

use crate::catalog::{load_compiled, privileged, OrError};
use crate::compile::{closure_rebuild, subject_levels, Compiled, Effect};
use pgrx::prelude::*;
use pgrx::spi::SpiClient;
use pgrx::datum::DatumWithOid;
use std::collections::BTreeSet;

const FIELDS: usize = 6;

type Rule = (String, [String; FIELDS]);

pub fn rebuild_closure(client: &mut SpiClient, model: &str, c: &Compiled) {
    let key = format!("pg_rbac:{model}");
    client.update("select pg_advisory_xact_lock(hashtext($1))", None, &[key.as_str().into()]).or_error();
    for g in c.roles.keys() {
        for sql in closure_rebuild(model, c, g) {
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

#[pg_trigger(sql = false)]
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

/// Splits a policy line the way Casbin's CSV loader does.
pub fn parse_csv_line(line: &str) -> Option<Vec<String>> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let finish = |f: &str| {
        let f = f.trim();
        if f.len() >= 2 && f.starts_with('"') && f.ends_with('"') {
            f[1..f.len() - 1].to_owned()
        } else {
            f.to_owned()
        }
    };
    let (mut fields, mut cur, mut quoted) = (vec![], String::new(), false);
    for ch in line.chars() {
        match ch {
            ',' if !quoted => fields.push(finish(&std::mem::take(&mut cur))),
            '"' => {
                quoted = !quoted;
                cur.push(ch);
            }
            _ => cur.push(ch),
        }
    }
    fields.push(finish(&cur));
    Some(fields)
}

/// Rules in file order, without duplicates; order decides priority ties.
fn parse_policy(c: &Compiled, policy: &str) -> Vec<Rule> {
    let mut out = vec![];
    let mut seen = BTreeSet::new();
    for (n, line) in policy.lines().enumerate() {
        let Some(fields) = parse_csv_line(line) else { continue };
        let (ptype, vals) = fields.split_first().expect("at least one field");
        let arity = c.arity(ptype).unwrap_or_else(|| error!("line {}: unknown policy type {ptype}", n + 1));
        if vals.is_empty() || vals.len() > arity {
            error!("line {}: {ptype} takes 1 to {arity} fields, got {}", n + 1, vals.len());
        }
        let mut v: [String; FIELDS] = Default::default();
        v[..vals.len()].clone_from_slice(vals);
        if seen.insert((ptype.clone(), v.clone())) {
            out.push((ptype.clone(), v));
        }
    }
    out
}

fn stored_rules(client: &SpiClient, model: &str) -> BTreeSet<Rule> {
    client
        .select(
            "select ptype, v0, v1, v2, v3, v4, v5 from rbac.rule where model = $1",
            None,
            &[model.into()],
        )
        .or_error()
        .map(|row| {
            let f = |i| row.get::<String>(i).or_error().unwrap_or_default();
            (f(1), [f(2), f(3), f(4), f(5), f(6), f(7)])
        })
        .collect()
}

/// unnest() arguments ($2..$8) for a batch of rules.
fn columns<'a>(rules: impl Iterator<Item = &'a Rule>) -> Vec<Vec<String>> {
    let mut cols = vec![vec![]; FIELDS + 1];
    for (ptype, v) in rules {
        cols[0].push(ptype.clone());
        for (i, x) in v.iter().enumerate() {
            cols[i + 1].push(x.clone());
        }
    }
    cols
}

fn write(client: &mut SpiClient, sql: &str, model: &str, rules: &[&Rule]) {
    if rules.is_empty() {
        return;
    }
    let mut args: Vec<DatumWithOid> = vec![model.into()];
    args.extend(columns(rules.iter().copied()).into_iter().map(DatumWithOid::from));
    client.update(sql, None, &args).or_error();
}

pub type LoadResult = Vec<(String, i64, i64, i64)>;

pub fn load_policy(policy: &str, model: &str, mode: &str, dry_run: bool) -> LoadResult {
    let replace = match mode {
        "merge" => false,
        "replace" => true,
        _ => error!("mode must be 'merge' or 'replace'"),
    };
    privileged(|| {
        Spi::connect_mut(|client| {
            let c = load_compiled(client, model).unwrap_or_else(|| error!("model \"{model}\" does not exist"));
            let want_list = parse_policy(&c, policy);
            let want: BTreeSet<Rule> = want_list.iter().cloned().collect();
            let have = stored_rules(client, model);
            let added: Vec<&Rule> = want_list.iter().filter(|r| !have.contains(*r)).collect();
            let removed: Vec<&Rule> = if replace { have.difference(&want).collect() } else { vec![] };
            let result = c
                .ptypes()
                .map(|pt| {
                    let n = |rs: &mut dyn Iterator<Item = &Rule>| rs.filter(|r| r.0 == pt).count() as i64;
                    let unchanged = n(&mut want.intersection(&have));
                    (pt.to_owned(), n(&mut added.iter().copied()), n(&mut removed.iter().copied()), unchanged)
                })
                .collect();
            if !dry_run {
                write(
                    client,
                    "delete from rbac.rule r \
                     using unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[]) \
                       d(ptype, v0, v1, v2, v3, v4, v5) \
                     where r.model = $1 and r.ptype = d.ptype and r.v0 = d.v0 and r.v1 = d.v1 \
                       and r.v2 = d.v2 and r.v3 = d.v3 and r.v4 = d.v4 and r.v5 = d.v5",
                    model,
                    &removed,
                );
                write(
                    client,
                    "insert into rbac.rule (model, ptype, v0, v1, v2, v3, v4, v5) \
                     select $1, * from unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[])",
                    model,
                    &added,
                );
            }
            result
        })
    })
}

pub fn export_policy(model: &str) -> String {
    privileged(|| {
        Spi::connect(|client| {
            if load_compiled(client, model).is_none() {
                error!("model \"{model}\" does not exist");
            }
            let rows = client
                .select(
                    "select ptype, v0, v1, v2, v3, v4, v5 from rbac.rule where model = $1 \
                     order by ptype <> 'p', ptype, id",
                    None,
                    &[model.into()],
                )
                .or_error();
            let mut out = String::new();
            for row in rows {
                let mut fields: Vec<String> =
                    (1..=FIELDS + 1).map(|i| row.get::<String>(i).or_error().unwrap_or_default()).collect();
                while fields.last().is_some_and(String::is_empty) {
                    fields.pop();
                }
                let quoted: Vec<String> = fields
                    .iter()
                    .map(|f| if f.contains(',') || f.trim() != f { format!("\"{f}\"") } else { f.clone() })
                    .collect();
                out.push_str(&quoted.join(", "));
                out.push('\n');
            }
            out
        })
    })
}
