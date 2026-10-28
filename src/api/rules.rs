//! Rule management after Casbin's management API. Rules are text[] in definition order (missing
//! trailing fields are ''); role rules are [member, role] or [member, role, dom]. Writes run as
//! the extension owner (execute revoked from public); reads need SELECT on rbac.rule
//! (rbac.role_closure for has_link).

use crate::catalog::{self, OrError};
use crate::compile::closure_leaf;
use crate::rules::{self, Kind};
use pgrx::array::RawArray;
use pgrx::callconv::{Arg, ArgAbi};
use pgrx::pgrx_sql_entity_graph::metadata::{
    ArgumentError, ReturnsError, ReturnsRef, SqlMappingRef, SqlTranslatable, TypeOrigin,
};
use pgrx::prelude::*;
use pgrx::FromDatum;
use std::ptr::NonNull;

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
    rules::add(model, ptype, Kind::Policy, &[values(rule)])
}

/// AddPolicies: false, and nothing added, if any rule already exists.
#[pg_extern(volatile, security_definer)]
fn add_policies(rules: Rules, ptype: default!(&str, "'p'"), model: default!(&str, "'default'")) -> bool {
    rules::add(model, ptype, Kind::Policy, &rules.0)
}

/// RemovePolicy: false if the rule does not exist.
#[pg_extern(volatile, security_definer)]
fn remove_policy(rule: Array<&str>, ptype: default!(&str, "'p'"), model: default!(&str, "'default'")) -> bool {
    rules::remove(model, ptype, Kind::Policy, &[values(rule)])
}

/// RemovePolicies: false, and nothing removed, if any rule does not exist.
#[pg_extern(volatile, security_definer)]
fn remove_policies(rules: Rules, ptype: default!(&str, "'p'"), model: default!(&str, "'default'")) -> bool {
    rules::remove(model, ptype, Kind::Policy, &rules.0)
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
    rules::remove_filtered(model, ptype, Kind::Policy, field_index, &values(field_values))
}

/// UpdatePolicy: false if old_rule does not exist or new_rule already does.
#[pg_extern(volatile, security_definer)]
fn update_policy(
    old_rule: Array<&str>,
    new_rule: Array<&str>,
    ptype: default!(&str, "'p'"),
    model: default!(&str, "'default'"),
) -> bool {
    rules::update(model, ptype, Kind::Policy, &values(old_rule), &values(new_rule))
}

/// HasPolicy.
#[pg_extern(stable)]
fn has_policy(rule: Array<&str>, ptype: default!(&str, "'p'"), model: default!(&str, "'default'")) -> bool {
    rules::has(model, ptype, Kind::Policy, &values(rule))
}

/// AddGroupingPolicy.
#[pg_extern(volatile, security_definer)]
fn add_role(rule: Array<&str>, gtype: default!(&str, "'g'"), model: default!(&str, "'default'")) -> bool {
    rules::add(model, gtype, Kind::Role, &[values(rule)])
}

/// AddGroupingPolicies.
#[pg_extern(volatile, security_definer)]
fn add_roles(rules: Rules, gtype: default!(&str, "'g'"), model: default!(&str, "'default'")) -> bool {
    rules::add(model, gtype, Kind::Role, &rules.0)
}

/// RemoveGroupingPolicy.
#[pg_extern(volatile, security_definer)]
fn remove_role(rule: Array<&str>, gtype: default!(&str, "'g'"), model: default!(&str, "'default'")) -> bool {
    rules::remove(model, gtype, Kind::Role, &[values(rule)])
}

/// RemoveGroupingPolicies.
#[pg_extern(volatile, security_definer)]
fn remove_roles(rules: Rules, gtype: default!(&str, "'g'"), model: default!(&str, "'default'")) -> bool {
    rules::remove(model, gtype, Kind::Role, &rules.0)
}

/// RemoveFilteredGroupingPolicy.
#[pg_extern(volatile, security_definer)]
fn remove_filtered_role(
    field_index: i32,
    field_values: Array<&str>,
    gtype: default!(&str, "'g'"),
    model: default!(&str, "'default'"),
) -> bool {
    rules::remove_filtered(model, gtype, Kind::Role, field_index, &values(field_values))
}

/// UpdateGroupingPolicy.
#[pg_extern(volatile, security_definer)]
fn update_role(
    old_rule: Array<&str>,
    new_rule: Array<&str>,
    gtype: default!(&str, "'g'"),
    model: default!(&str, "'default'"),
) -> bool {
    rules::update(model, gtype, Kind::Role, &values(old_rule), &values(new_rule))
}

/// HasGroupingPolicy.
#[pg_extern(stable)]
fn has_role(rule: Array<&str>, gtype: default!(&str, "'g'"), model: default!(&str, "'default'")) -> bool {
    rules::has(model, gtype, Kind::Role, &values(rule))
}

/// HasLink: member reaches role directly or through other roles (in domain dom).
///   select p from rbac.get_policy('p', 'docs') p where rbac.has_link('alice', p->>'sub', model => 'docs');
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
    if !m.c.roles.contains_key(gtype) {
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
