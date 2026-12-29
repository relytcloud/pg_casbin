//! Upgrades from older versions of pg_casbin, called by the upgrade scripts in sql/. Each is
//! deprecated and goes with the upgrades it serves in 1.0.0.
// The wrappers pg_extern generates call the deprecated functions.
#![allow(deprecated)]

use crate::EXTSCHEMA;
use crate::model::{Field, Model, update_model_relations};
use pgrx::prelude::*;

/// Keys model `model`'s role links with a domain by member, domain and role, as 0.5.0 creates
/// them, in place of their field order. Declared, run and dropped by the upgrade script to 0.5.0.
#[pg_extern(volatile, sql = false)]
#[deprecated(
    since = "0.5.0",
    note = "remove in 1.0.0 with upgrades from before 0.5.0"
)]
fn rekey_role_links_0_4_to_0_5(model: &str) -> Result<(), crate::Error> {
    let compiled =
        Model::cached(model)?.ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
    Spi::connect_mut(|client| -> Result<(), crate::Error> {
        for gtype in compiled.role_keys().filter(|&g| compiled.has_domain(g)) {
            let rekey_stmt = client
                .select(
                    "SELECT pg_catalog.format('ALTER TABLE %s DROP CONSTRAINT %I, ADD PRIMARY KEY (%s)',
                        conrelid::pg_catalog.regclass, conname, $2)
                    FROM pg_catalog.pg_constraint
                    WHERE conrelid = $1::pg_catalog.regclass AND contype = 'p'",
                    Some(1),
                    &[
                        compiled.rule_table(gtype).to_string().into(),
                        compiled.primary_key_columns(gtype).into(),
                    ],
                )?
                .first()
                .get_one::<&str>()?;
            if let Some(stmt) = rekey_stmt {
                client.update(stmt, None, &[])?;
            }
        }
        Ok(())
    })
}

/// Makes the priority columns of model `model`'s rules bigint, as 0.5.4 creates them, in place of
/// text: '' becomes the last priority, and a rule that differs from another only in how its
/// priority is written, or a priority that is no integer, fails the upgrade. Declared, run and
/// dropped by the upgrade script to 0.5.4.
#[pg_extern(volatile, sql = false)]
#[deprecated(
    since = "0.5.4",
    note = "remove in 1.0.0 with upgrades from before 0.5.4"
)]
fn retype_priority_0_5_3_to_0_5_4(model: &str) -> Result<(), crate::Error> {
    let compiled =
        Model::cached(model)?.ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
    let retype_stmts = compiled
        .ptypes()
        .filter_map(|ptype| {
            let priority = &compiled.field_columns(ptype)[compiled.priority_position(ptype)?];
            Some(format!(
                "ALTER TABLE {rule_table} ALTER COLUMN {priority} DROP DEFAULT, \
                 ALTER COLUMN {priority} TYPE bigint \
                 USING coalesce(nullif({priority}, '')::bigint, {last}), \
                 ALTER COLUMN {priority} SET DEFAULT {last}",
                rule_table = compiled.rule_table(ptype),
                last = Field::LAST_PRIORITY
            ))
        })
        .collect::<Vec<_>>();
    if retype_stmts.is_empty() {
        return Ok(());
    }
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), crate::Error> {
        // The views read the columns, and are created again from the model.
        client.update(
            &format!("DROP VIEW IF EXISTS {EXTSCHEMA}.rule, {EXTSCHEMA}.rule_{model}"),
            None,
            &[],
        )?;
        for stmt in &retype_stmts {
            client.update(stmt, None, &[])?;
        }
        update_model_relations(client, &compiled)
    })
}
