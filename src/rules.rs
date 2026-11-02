//! Rules: closure maintenance, the change trigger, and Casbin-style rule management.
//!
//! Rule management after Casbin's management API. Rules are text[] in definition order (missing
//! trailing fields are ''); role rules are [member, role] or [member, role, dom]. Writes run as
//! the extension owner (execute revoked from public); reads need SELECT on pgcasbin.rule
//! (pgcasbin.role_closure for has_link).

use crate::EXTSCHEMA;
use crate::Error;
use crate::model::{Effect, Model, RULE_COLUMNS, rule_columns};
use crate::pg::{OkOrPgError, UnwrapOrPgError};
use pgrx::FromDatum;
use pgrx::array::RawArray;
use pgrx::callconv::{Arg, ArgAbi};
use pgrx::datum::DatumWithOid;
use pgrx::pgrx_sql_entity_graph::metadata::{
    ArgumentError, ReturnsError, ReturnsRef, SqlMappingRef, SqlTranslatable, TypeOrigin,
};
use pgrx::prelude::*;
use pgrx::spi::SpiClient;
use std::ptr::NonNull;

type Rule = [String; RULE_COLUMNS];

/// Keeps role closures and subject levels current after a statement on rule tables. Changes are
/// read from the transition tables; TRUNCATE has none and rebuilds the model (the trigger's
/// argument) or, on pgcasbin.rule itself, every model.
#[pg_trigger]
fn rule_changed<'a>(
    trigger: &'a PgTrigger<'a>,
) -> Result<Option<PgHeapTuple<'a, AllocatedByPostgres>>, PgTriggerError> {
    let args = trigger.extra_args()?;
    let tables: Vec<&str> = [
        trigger.new_transition_table_name(),
        trigger.old_transition_table_name(),
    ]
    .into_iter()
    .filter_map(UnwrapOrPgError::unwrap_or_pg_error)
    .collect();
    crate::pg::Spi::privileged_connect_mut(|client| {
        if tables.is_empty() {
            let models = if args.is_empty() {
                client
                    .select(&format!("SELECT name FROM {EXTSCHEMA}.model"), None, &[])
                    .unwrap_or_pg_error()
                    .map(|row| row.get::<String>(1).map(Option::unwrap_or_default))
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap_or_pg_error()
            } else {
                args
            };
            for model in &models {
                refresh(client, model, None);
            }
            return;
        }
        unsafe {
            pg_sys::SPI_register_trigger_data(
                trigger.trigger_data() as *const pg_sys::TriggerData as *mut pg_sys::TriggerData
            );
        }
        let changed_types = tables
            .iter()
            .map(|t| format!("SELECT model, ptype FROM {t}"))
            .collect::<Vec<_>>()
            .join(" UNION ");
        let changes = client
            .select(
                format!("{changed_types} ORDER BY model, ptype").as_str(),
                None,
                &[],
            )
            .unwrap_or_pg_error()
            .map(|row| {
                Ok((
                    row.get::<String>(1)?.unwrap_or_default(),
                    row.get::<String>(2)?.unwrap_or_default(),
                ))
            })
            .collect::<Result<Vec<_>, pgrx::spi::Error>>()
            .unwrap_or_pg_error();
        for model_changes in changes.chunk_by(|a, b| a.0 == b.0) {
            let ptypes: Vec<String> = model_changes
                .iter()
                .map(|(_, ptype)| ptype.clone())
                .collect();
            refresh(client, &model_changes[0].0, Some((&ptypes, &tables)));
        }
    });
    Ok(None)
}

/// Brings `model`'s role closures and subject levels up to date and notifies listeners.
/// `changed` holds the rule types a statement changed and its transition tables; only the closure
/// rows those changes can affect are recomputed. None rebuilds everything.
fn refresh(client: &mut SpiClient, model: &str, changed: Option<(&[String], &[&str])>) {
    let Some(c) = Model::new_from_cached(model) else {
        return;
    };
    let key = format!("pg_casbin:{model}");
    client
        .update(
            "SELECT pg_advisory_xact_lock(hashtext($1))",
            None,
            &[key.as_str().into()],
        )
        .unwrap_or_pg_error();
    let mut roles_changed = false;
    for (gtype, _) in c.role_types() {
        match changed {
            None => {
                for sql in c.closure_rebuild_sql_iter(&gtype) {
                    client.update(sql.as_str(), None, &[]).unwrap_or_pg_error();
                }
            }
            Some((ptypes, tables)) if ptypes.contains(&gtype) => {
                client
                    .update(c.closure_update_sql(&gtype, tables).as_str(), None, &[])
                    .unwrap_or_pg_error();
            }
            Some(_) => continue,
        }
        roles_changed = true;
    }
    if roles_changed && c.effect == Effect::SubjectPriority {
        for sql in c.subject_levels_sql_iter() {
            client.update(sql.as_str(), None, &[]).unwrap_or_pg_error();
        }
    }
    client
        .update(
            "SELECT pg_notify('casbin_policy', $1)",
            None,
            &[model.into()],
        )
        .unwrap_or_pg_error();
}

/// Policy types (`p`, `p2`, ...) or role definitions (`g`, `g2`, ...).
#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Policy,
    Role,
}

fn to_rule(values: &[Option<String>], ptype: &str, arity: usize) -> Rule {
    (!values.is_empty() && values.len() <= arity).ok_or_pg_error(|| Error::RuleFields {
        ptype: ptype.to_owned(),
        arity,
        got: values.len(),
    });
    let mut r: Rule = Default::default();
    for (i, v) in values.iter().enumerate() {
        r[i] = v.clone().ok_or_pg_error(|| Error::NullRuleField);
    }
    r
}

/// Condition matching one stored rule: $1 model, $2 ptype, $3.. its fields.
fn match_rule() -> String {
    format!(
        "model = $1 and ptype = $2 and {}",
        rule_columns(" and ", |i| format!("v{i} = ${}", i + 3))
    )
}

fn args<'a>(model: &'a str, ptype: &'a str, r: &'a Rule) -> Vec<DatumWithOid<'a>> {
    let mut a: Vec<DatumWithOid> = vec![model.into(), ptype.into()];
    a.extend(r.iter().map(|v| v.as_str().into()));
    a
}

/// The arity of `model`'s rule type `ptype`, which must be of the given kind.
fn arity(model: &str, ptype: &str, kind: Kind) -> usize {
    let m = crate::pg::privileged(|| Model::new_from_cached(model))
        .ok_or_pg_error(|| Error::ModelNotFound(model.to_owned()));
    let is_role = m.role(ptype).is_some();
    let names = || (model.to_owned(), ptype.to_owned());
    let err = match m.arity(ptype) {
        Some(n) if is_role == (kind == Kind::Role) => return n,
        Some(_) if is_role => {
            let (model, ptype) = names();
            Error::NotPolicyType { model, ptype }
        }
        Some(_) => {
            let (model, ptype) = names();
            Error::NotRoleDefinition { model, ptype }
        }
        None => {
            let (model, ptype) = names();
            Error::UnknownRuleType { model, ptype }
        }
    };
    error!("{err}")
}

/// `unnest(...) AS {name}(v0, ..., v5)` over the rule columns bound by `rule_args`.
fn unnest_rules(name: &str) -> String {
    format!(
        "unnest({}) AS {name}({})",
        rule_columns(", ", |i| format!("${}::text[]", i + 3)),
        rule_columns(", ", |i| format!("v{i}"))
    )
}

/// $1 model, $2 ptype, $3.. one text[] per rule column.
fn rule_args<'a>(model: &'a str, ptype: &'a str, rules: &[Rule]) -> Vec<DatumWithOid<'a>> {
    let mut a: Vec<DatumWithOid> = vec![model.into(), ptype.into()];
    a.extend(
        (0..RULE_COLUMNS)
            .map(|i| DatumWithOid::from(rules.iter().map(|r| r[i].clone()).collect::<Vec<_>>())),
    );
    a
}

/// Adds all rules, or none if any already exists or the batch repeats one (Casbin's
/// AddPolicies).
fn add(model: &str, ptype: &str, kind: Kind, rules: &[Vec<Option<String>>]) -> bool {
    let n = arity(model, ptype, kind);
    let rules: Vec<Rule> = rules.iter().map(|r| to_rule(r, ptype, n)).collect();
    let columns = rule_columns(", ", |i| format!("v{i}"));
    let new_rules = unnest_rules("new_rules");
    let inserted = crate::pg::Spi::privileged_connect_mut(|client| {
        client
            .update(
                format!(
                    "WITH new_rules AS (
                        SELECT * FROM {new_rules}
                    )
                    INSERT INTO {EXTSCHEMA}.rule (model, ptype, {columns})
                    SELECT $1, $2, {columns} FROM new_rules
                    WHERE NOT EXISTS (
                        SELECT 1 FROM new_rules GROUP BY {columns} HAVING count(*) > 1
                    ) AND NOT EXISTS (
                        SELECT 1 FROM new_rules JOIN {EXTSCHEMA}.rule existing USING ({columns})
                        WHERE existing.model = $1 AND existing.ptype = $2
                    )
                    RETURNING 1"
                )
                .as_str(),
                None,
                &rule_args(model, ptype, &rules),
            )
            .unwrap_or_pg_error()
            .len()
    });
    inserted == rules.len()
}

/// Removes all rules, or none if any does not exist (Casbin's RemovePolicies).
fn remove(model: &str, ptype: &str, kind: Kind, rules: &[Vec<Option<String>>]) -> bool {
    let n = arity(model, ptype, kind);
    let mut rules: Vec<Rule> = rules.iter().map(|r| to_rule(r, ptype, n)).collect();
    rules.sort();
    rules.dedup();
    let columns = rule_columns(", ", |i| format!("v{i}"));
    let targets = unnest_rules("targets");
    let existing_columns = rule_columns(", ", |i| format!("existing.v{i}"));
    let target_columns = rule_columns(", ", |i| format!("targets.v{i}"));
    let deleted = crate::pg::Spi::privileged_connect_mut(|client| {
        client
            .update(
                format!(
                    "WITH targets AS (
                        SELECT * FROM {targets}
                    ), found AS (
                        SELECT 1 FROM {EXTSCHEMA}.rule existing JOIN targets USING ({columns})
                        WHERE existing.model = $1 AND existing.ptype = $2
                    )
                    DELETE FROM {EXTSCHEMA}.rule existing USING targets
                    WHERE existing.model = $1 AND existing.ptype = $2
                    AND ({existing_columns}) = ({target_columns})
                    AND (SELECT count(*) FROM found) = (SELECT count(*) FROM targets)
                    RETURNING 1"
                )
                .as_str(),
                None,
                &rule_args(model, ptype, &rules),
            )
            .unwrap_or_pg_error()
            .len()
    });
    deleted == rules.len()
}

/// Removes rules whose fields from `field_index` on equal `values`; '' matches anything
/// (Casbin's RemoveFilteredPolicy).
fn remove_filtered(
    model: &str,
    ptype: &str,
    kind: Kind,
    field_index: i32,
    values: &[Option<String>],
) -> bool {
    let n = arity(model, ptype, kind);
    crate::pg::Spi::privileged_connect_mut(|client| {
        let start = usize::try_from(field_index).unwrap_or(usize::MAX);
        (!values.is_empty() && start.saturating_add(values.len()) <= n).ok_or_pg_error(|| {
            Error::FieldIndexOutOfRange {
                field_index,
                count: values.len(),
                ptype: ptype.to_owned(),
                arity: n,
            }
        });
        let mut a: Vec<DatumWithOid> = vec![model.into(), ptype.into()];
        let mut conds = vec!["model = $1".to_owned(), "ptype = $2".to_owned()];
        for (i, v) in values.iter().enumerate() {
            let v = v.as_deref().ok_or_pg_error(|| Error::NullFieldValue);
            if !v.is_empty() {
                a.push(v.into());
                conds.push(format!("v{} = ${}", start + i, a.len()));
            }
        }
        let sql = format!(
            "delete from {EXTSCHEMA}.rule where {} returning 1",
            conds.join(" and ")
        );
        !client
            .update(sql.as_str(), None, &a)
            .unwrap_or_pg_error()
            .is_empty()
    })
}

/// Replaces `old` with `new`; false if `old` is missing or `new` already exists.
fn update(
    model: &str,
    ptype: &str,
    kind: Kind,
    old: &[Option<String>],
    new: &[Option<String>],
) -> bool {
    let n = arity(model, ptype, kind);
    let (old, new) = (to_rule(old, ptype, n), to_rule(new, ptype, n));
    let mut a = args(model, ptype, &old);
    a.extend(new.iter().map(|v| DatumWithOid::from(v.as_str())));
    let set_new = rule_columns(", ", |i| format!("v{i} = ${}", i + 3 + RULE_COLUMNS));
    let is_new = rule_columns(" AND ", |i| format!("v{i} = ${}", i + 3 + RULE_COLUMNS));
    let matches_old = match_rule();
    let updated = crate::pg::Spi::privileged_connect_mut(|client| {
        client
            .update(
                format!(
                    "UPDATE {EXTSCHEMA}.rule SET {set_new}
                    WHERE {matches_old}
                    AND NOT EXISTS (SELECT 1 FROM {EXTSCHEMA}.rule WHERE model = $1 AND ptype = $2 AND {is_new})
                    RETURNING 1"
                )
                .as_str(),
                None,
                &a,
            )
            .unwrap_or_pg_error()
            .len()
    });
    updated > 0
}

/// Whether the rule is stored; runs with the caller's privileges.
fn has(model: &str, ptype: &str, kind: Kind, rule: &[Option<String>]) -> bool {
    let n = arity(model, ptype, kind);
    let rule = to_rule(rule, ptype, n);
    Spi::connect(|client| {
        !client
            .select(
                format!("SELECT 1 FROM {EXTSCHEMA}.rule WHERE {}", match_rule()).as_str(),
                Some(1),
                &args(model, ptype, &rule),
            )
            .unwrap_or_pg_error()
            .is_empty()
    })
}

/// A `text[][]` of rules, one per row, or a `text[]` holding a single rule.
struct Rules(Vec<Vec<Option<String>>>);

impl FromDatum for Rules {
    unsafe fn from_polymorphic_datum(
        datum: pg_sys::Datum,
        is_null: bool,
        _: pg_sys::Oid,
    ) -> Option<Rules> {
        if is_null {
            return None;
        }
        let dims = unsafe {
            let ptr = pg_sys::pg_detoast_datum(datum.cast_mut_ptr()) as *mut pg_sys::ArrayType;
            RawArray::from_ptr(NonNull::new(ptr)?).dims().to_vec()
        };
        let flat = unsafe { Vec::<Option<String>>::from_datum(datum, false)? };
        Some(Rules(match dims[..] {
            [] => vec![],
            [_] => vec![flat],
            [_, width] => flat.chunks(width as usize).map(<[_]>::to_vec).collect(),
            _ => error!("{}", Error::RulesArrayDimensions),
        }))
    }
}

unsafe impl<'fcx> ArgAbi<'fcx> for Rules {
    unsafe fn unbox_arg_unchecked(arg: Arg<'_, 'fcx>) -> Rules {
        unsafe {
            arg.unbox_arg_using_from_datum::<Rules>()
                .expect("rules are not null")
        }
    }
}

unsafe impl SqlTranslatable for Rules {
    const TYPE_IDENT: &'static str = <Vec<String> as SqlTranslatable>::TYPE_IDENT;
    const TYPE_ORIGIN: TypeOrigin = <Vec<String> as SqlTranslatable>::TYPE_ORIGIN;
    const ARGUMENT_SQL: Result<SqlMappingRef, ArgumentError> =
        <Vec<String> as SqlTranslatable>::ARGUMENT_SQL;
    const RETURN_SQL: Result<ReturnsRef, ReturnsError> =
        <Vec<String> as SqlTranslatable>::RETURN_SQL;
}

fn values(rule: Array<&str>) -> Vec<Option<String>> {
    rule.iter().map(|v| v.map(str::to_owned)).collect()
}

/// AddPolicy: false if the rule already exists.
#[pg_extern(volatile, security_definer)]
fn add_policy(
    rule: Array<&str>,
    ptype: default!(&str, "'p'"),
    model: default!(&str, "'default'"),
) -> bool {
    add(model, ptype, Kind::Policy, &[values(rule)])
}

/// AddPolicies: false, and nothing added, if any rule already exists.
#[pg_extern(volatile, security_definer)]
fn add_policies(
    rules: Rules,
    ptype: default!(&str, "'p'"),
    model: default!(&str, "'default'"),
) -> bool {
    add(model, ptype, Kind::Policy, &rules.0)
}

/// RemovePolicy: false if the rule does not exist.
#[pg_extern(volatile, security_definer)]
fn remove_policy(
    rule: Array<&str>,
    ptype: default!(&str, "'p'"),
    model: default!(&str, "'default'"),
) -> bool {
    remove(model, ptype, Kind::Policy, &[values(rule)])
}

/// RemovePolicies: false, and nothing removed, if any rule does not exist.
#[pg_extern(volatile, security_definer)]
fn remove_policies(
    rules: Rules,
    ptype: default!(&str, "'p'"),
    model: default!(&str, "'default'"),
) -> bool {
    remove(model, ptype, Kind::Policy, &rules.0)
}

/// RemoveFilteredPolicy: removes rules whose fields from field_index (0-based) on equal
/// field_values; '' matches any value. True if any rule was removed.
#[pg_extern(volatile, security_definer)]
fn remove_filtered_policy(
    field_index: i32,
    field_values: Array<&str>,
    ptype: default!(&str, "'p'"),
    model: default!(&str, "'default'"),
) -> bool {
    remove_filtered(
        model,
        ptype,
        Kind::Policy,
        field_index,
        &values(field_values),
    )
}

/// UpdatePolicy: false if old_rule does not exist or new_rule already does.
#[pg_extern(volatile, security_definer)]
fn update_policy(
    old_rule: Array<&str>,
    new_rule: Array<&str>,
    ptype: default!(&str, "'p'"),
    model: default!(&str, "'default'"),
) -> bool {
    update(
        model,
        ptype,
        Kind::Policy,
        &values(old_rule),
        &values(new_rule),
    )
}

/// HasPolicy.
#[pg_extern(stable)]
fn has_policy(
    rule: Array<&str>,
    ptype: default!(&str, "'p'"),
    model: default!(&str, "'default'"),
) -> bool {
    has(model, ptype, Kind::Policy, &values(rule))
}

/// AddGroupingPolicy.
#[pg_extern(volatile, security_definer)]
fn add_role(
    rule: Array<&str>,
    gtype: default!(&str, "'g'"),
    model: default!(&str, "'default'"),
) -> bool {
    add(model, gtype, Kind::Role, &[values(rule)])
}

/// AddGroupingPolicies.
#[pg_extern(volatile, security_definer)]
fn add_roles(
    rules: Rules,
    gtype: default!(&str, "'g'"),
    model: default!(&str, "'default'"),
) -> bool {
    add(model, gtype, Kind::Role, &rules.0)
}

/// RemoveGroupingPolicy.
#[pg_extern(volatile, security_definer)]
fn remove_role(
    rule: Array<&str>,
    gtype: default!(&str, "'g'"),
    model: default!(&str, "'default'"),
) -> bool {
    remove(model, gtype, Kind::Role, &[values(rule)])
}

/// RemoveGroupingPolicies.
#[pg_extern(volatile, security_definer)]
fn remove_roles(
    rules: Rules,
    gtype: default!(&str, "'g'"),
    model: default!(&str, "'default'"),
) -> bool {
    remove(model, gtype, Kind::Role, &rules.0)
}

/// RemoveFilteredGroupingPolicy.
#[pg_extern(volatile, security_definer)]
fn remove_filtered_role(
    field_index: i32,
    field_values: Array<&str>,
    gtype: default!(&str, "'g'"),
    model: default!(&str, "'default'"),
) -> bool {
    remove_filtered(model, gtype, Kind::Role, field_index, &values(field_values))
}

/// UpdateGroupingPolicy.
#[pg_extern(volatile, security_definer)]
fn update_role(
    old_rule: Array<&str>,
    new_rule: Array<&str>,
    gtype: default!(&str, "'g'"),
    model: default!(&str, "'default'"),
) -> bool {
    update(
        model,
        gtype,
        Kind::Role,
        &values(old_rule),
        &values(new_rule),
    )
}

/// HasGroupingPolicy.
#[pg_extern(stable)]
fn has_role(
    rule: Array<&str>,
    gtype: default!(&str, "'g'"),
    model: default!(&str, "'default'"),
) -> bool {
    has(model, gtype, Kind::Role, &values(rule))
}

/// Field names of a rule type in column order: `p`'s from the model's policy definition,
/// [member, role] or [member, role, dom] for role definitions. NULL if the model or type does
/// not exist. Used by get_policy/get_role to key rules by name.
#[pg_extern(stable)]
fn field_names(ptype: &str, model: default!(&str, "'default'")) -> Option<Vec<String>> {
    Model::new_from_cached(model)?.field_names(ptype)
}

/// HasLink: member reaches role directly or through other roles (in domain dom).
///   select p from pgcasbin.get_policy('p', 'docs') p where pgcasbin.has_link('alice', p->>'sub', model => 'docs');
#[pg_extern(stable)]
fn has_link(
    member: &str,
    role: &str,
    dom: default!(&str, "''"),
    gtype: default!(&str, "'g'"),
    model: default!(&str, "'default'"),
) -> bool {
    if member == role {
        return true;
    }
    let m = Model::new_from_cached(model).ok_or_pg_error(|| Error::ModelNotFound(model.to_owned()));
    m.role(gtype)
        .ok_or_pg_error(|| Error::UnknownRoleDefinition {
            model: model.to_owned(),
            gtype: gtype.to_owned(),
        });
    let wildcard = m.wildcard(gtype).unwrap_or(dom);
    Spi::connect(|client| {
        client
            .select(
                m.has_link_sql(gtype).as_str(),
                None,
                &[member.into(), role.into(), dom.into(), wildcard.into()],
            )?
            .first()
            .get_one::<bool>()
    })
    .unwrap_or_pg_error()
    .unwrap_or(false)
}
