//! Rules: closure maintenance, the change trigger, and Casbin-style rule management.
//!
//! Rule management after Casbin's management API. Rules are text[] in definition order (missing
//! trailing fields are ''); role rules are [member, role] or [member, role, dom]. Writes run as
//! the extension owner (execute revoked from public); reads need SELECT on casbin.rule
//! (casbin.role_closure for has_link).

use crate::catalog::{self, load_compiled, privileged, OrError};
use crate::model::{bind, closure_leaf, Effect, Model};
use pgrx::array::RawArray;
use pgrx::callconv::{Arg, ArgAbi};
use pgrx::datum::DatumWithOid;
use pgrx::pgrx_sql_entity_graph::metadata::{
    ArgumentError, ReturnsError, ReturnsRef, SqlMappingRef, SqlTranslatable, TypeOrigin,
};
use pgrx::prelude::*;
use pgrx::spi::SpiClient;
use pgrx::FromDatum;
use std::ptr::NonNull;

const FIELDS: usize = 6;

type Rule = [String; FIELDS];

#[pg_trigger]
fn rule_changed<'a>(
    trigger: &'a PgTrigger<'a>,
) -> Result<Option<PgHeapTuple<'a, AllocatedByPostgres>>, PgTriggerError> {
    let mut models = trigger.extra_args()?;
    // Without a model argument, the statement was on casbin.rule itself: read the touched
    // models from its transition tables.
    if models.is_empty() {
        models = privileged(|| {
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
                    "select name from casbin.model".to_owned()
                } else {
                    format!("select distinct model from ({}) s", sources.join(" union all "))
                };
                client
                    .select(query.as_str(), None, &[])?
                    .map(|row| row.get::<String>(1).map(Option::unwrap_or_default))
                    .collect::<Result<Vec<_>, _>>()
            })
            .or_error()
        });
    }
    privileged(|| {
        Spi::connect_mut(|client| {
            for model in &models {
                let Some(c) = load_compiled(client, model) else { continue };
                let key = format!("pg_casbin:{model}");
                client.update("select pg_advisory_xact_lock(hashtext($1))", None, &[key.as_str().into()]).or_error();
                for (g, _) in c.role_types() {
                    for sql in c.closure_rebuild(&g) {
                        client.update(bind(&sql, model).as_str(), None, &[]).or_error();
                    }
                }
                if c.effect == Effect::SubjectPriority {
                    for sql in c.subject_levels() {
                        client.update(bind(&sql, model).as_str(), None, &[]).or_error();
                    }
                }
                client.update("select pg_notify('casbin_policy', $1)", None, &[model.as_str().into()]).or_error();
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
fn arity(c: &Model, model: &str, ptype: &str, kind: Kind) -> usize {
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
        .select(format!("select 1 from casbin.rule where {MATCH}").as_str(), Some(1), &args(model, ptype, r))
        .or_error()
        .is_empty()
}

fn compiled(client: &SpiClient, model: &str) -> Model {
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
                    "insert into casbin.rule (model, ptype, v0, v1, v2, v3, v4, v5) \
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
                    .update(format!("delete from casbin.rule where {MATCH}").as_str(), None, &args(model, ptype, r))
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
            let sql = format!("delete from casbin.rule where {} returning 1", conds.join(" and "));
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
                        "update casbin.rule set v0 = $9, v1 = $10, v2 = $11, v3 = $12, v4 = $13, v5 = $14 where {MATCH}"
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

/// A `text[][]` of rules, one per row, or a `text[]` holding a single rule.
struct Rules(Vec<Vec<Option<String>>>);

impl FromDatum for Rules {
    unsafe fn from_polymorphic_datum(datum: pg_sys::Datum, is_null: bool, _: pg_sys::Oid) -> Option<Rules> {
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
            _ => error!("rules must be a one- or two-dimensional array"),
        }))
    }
}

unsafe impl<'fcx> ArgAbi<'fcx> for Rules {
    unsafe fn unbox_arg_unchecked(arg: Arg<'_, 'fcx>) -> Rules {
        unsafe { arg.unbox_arg_using_from_datum::<Rules>().expect("rules are not null") }
    }
}

unsafe impl SqlTranslatable for Rules {
    const TYPE_IDENT: &'static str = <Vec<String> as SqlTranslatable>::TYPE_IDENT;
    const TYPE_ORIGIN: TypeOrigin = <Vec<String> as SqlTranslatable>::TYPE_ORIGIN;
    const ARGUMENT_SQL: Result<SqlMappingRef, ArgumentError> = <Vec<String> as SqlTranslatable>::ARGUMENT_SQL;
    const RETURN_SQL: Result<ReturnsRef, ReturnsError> = <Vec<String> as SqlTranslatable>::RETURN_SQL;
}

fn values(rule: Array<&str>) -> Vec<Option<String>> {
    rule.iter().map(|v| v.map(str::to_owned)).collect()
}

/// AddPolicy: false if the rule already exists.
#[pg_extern(volatile, security_definer)]
fn add_policy(rule: Array<&str>, ptype: default!(&str, "'p'"), model: default!(&str, "'default'")) -> bool {
    add(model, ptype, Kind::Policy, &[values(rule)])
}

/// AddPolicies: false, and nothing added, if any rule already exists.
#[pg_extern(volatile, security_definer)]
fn add_policies(rules: Rules, ptype: default!(&str, "'p'"), model: default!(&str, "'default'")) -> bool {
    add(model, ptype, Kind::Policy, &rules.0)
}

/// RemovePolicy: false if the rule does not exist.
#[pg_extern(volatile, security_definer)]
fn remove_policy(rule: Array<&str>, ptype: default!(&str, "'p'"), model: default!(&str, "'default'")) -> bool {
    remove(model, ptype, Kind::Policy, &[values(rule)])
}

/// RemovePolicies: false, and nothing removed, if any rule does not exist.
#[pg_extern(volatile, security_definer)]
fn remove_policies(rules: Rules, ptype: default!(&str, "'p'"), model: default!(&str, "'default'")) -> bool {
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
    remove_filtered(model, ptype, Kind::Policy, field_index, &values(field_values))
}

/// UpdatePolicy: false if old_rule does not exist or new_rule already does.
#[pg_extern(volatile, security_definer)]
fn update_policy(
    old_rule: Array<&str>,
    new_rule: Array<&str>,
    ptype: default!(&str, "'p'"),
    model: default!(&str, "'default'"),
) -> bool {
    update(model, ptype, Kind::Policy, &values(old_rule), &values(new_rule))
}

/// HasPolicy.
#[pg_extern(stable)]
fn has_policy(rule: Array<&str>, ptype: default!(&str, "'p'"), model: default!(&str, "'default'")) -> bool {
    has(model, ptype, Kind::Policy, &values(rule))
}

/// AddGroupingPolicy.
#[pg_extern(volatile, security_definer)]
fn add_role(rule: Array<&str>, gtype: default!(&str, "'g'"), model: default!(&str, "'default'")) -> bool {
    add(model, gtype, Kind::Role, &[values(rule)])
}

/// AddGroupingPolicies.
#[pg_extern(volatile, security_definer)]
fn add_roles(rules: Rules, gtype: default!(&str, "'g'"), model: default!(&str, "'default'")) -> bool {
    add(model, gtype, Kind::Role, &rules.0)
}

/// RemoveGroupingPolicy.
#[pg_extern(volatile, security_definer)]
fn remove_role(rule: Array<&str>, gtype: default!(&str, "'g'"), model: default!(&str, "'default'")) -> bool {
    remove(model, gtype, Kind::Role, &[values(rule)])
}

/// RemoveGroupingPolicies.
#[pg_extern(volatile, security_definer)]
fn remove_roles(rules: Rules, gtype: default!(&str, "'g'"), model: default!(&str, "'default'")) -> bool {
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
    update(model, gtype, Kind::Role, &values(old_rule), &values(new_rule))
}

/// HasGroupingPolicy.
#[pg_extern(stable)]
fn has_role(rule: Array<&str>, gtype: default!(&str, "'g'"), model: default!(&str, "'default'")) -> bool {
    has(model, gtype, Kind::Role, &values(rule))
}

/// Field names of a rule type in column order: `p`'s from the model's policy definition,
/// [member, role] or [member, role, dom] for role definitions. NULL if the model or type does
/// not exist. Used by get_policy/get_role to key rules by name.
#[pg_extern(stable)]
fn field_names(ptype: &str, model: default!(&str, "'default'")) -> Option<Vec<String>> {
    catalog::fields(model, ptype)
}

/// HasLink: member reaches role directly or through other roles (in domain dom).
///   select p from casbin.get_policy('p', 'docs') p where casbin.has_link('alice', p->>'sub', model => 'docs');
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
    let m = catalog::model(model);
    if m.c.role(gtype).is_none() {
        error!("model \"{model}\" has no role definition \"{gtype}\"");
    }
    let wildcard = m.c.wildcard(gtype).unwrap_or(dom);
    Spi::connect(|client| {
        client
            .select(
                format!(
                    "select exists (select 1 from {} where member = $1 and role = $2 and dom in ($3, $4))",
                    closure_leaf(model, gtype)
                )
                .as_str(),
                None,
                &[member.into(), role.into(), dom.into(), wildcard.into()],
            )?
            .first()
            .get_one::<bool>()
    })
    .or_error()
    .unwrap_or(false)
}
