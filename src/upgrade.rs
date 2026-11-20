//! Upgrades from older versions of pg_casbin, called by the upgrade scripts in sql/. Each is
//! deprecated and goes with the upgrades it serves in 1.0.0.
// The wrappers pg_extern generates call the deprecated functions.
#![allow(deprecated)]

use crate::EXTSCHEMA;
use crate::model::{MAX_RULE_COLUMNS, Model};
use itertools::Itertools;
use pgrx::prelude::*;

/// Moves model `model`'s rules from 0.3.0's partitions of pgcasbin.rule, with columns model,
/// ptype and v0..v5, into standalone rule tables with a column per field, their triggers and view;
/// refresh_model then adds the derived tables, indexes and dependencies. Data is not rewritten.
/// Declared, run and dropped by the upgrade script to 0.4.0.
#[pg_extern(volatile, sql = false)]
#[deprecated(
    since = "0.4.0",
    note = "remove in 1.0.0 with upgrades from before 0.4.0"
)]
fn migrate_rule_tables_0_3_to_0_4(model: &str) -> Result<(), crate::Error> {
    let compiled =
        Model::cached(model)?.ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
    Spi::connect_mut(|client| -> Result<(), crate::Error> {
        for ptype in compiled.ptypes() {
            let rule_table = compiled.rule_table(ptype).to_string();
            let field_columns = compiled.field_columns(ptype);
            client.update(
                &format!("ALTER TABLE {EXTSCHEMA}.rule_{model} DETACH PARTITION {rule_table}"),
                None,
                &[],
            )?;
            // The old key, check, triggers and statistics.
            let drop_stmt = client
                .select(
                    "SELECT pg_catalog.string_agg(stmt, '; ') FROM (
                        SELECT pg_catalog.format('ALTER TABLE %s DROP CONSTRAINT %I', conrelid::pg_catalog.regclass, conname)
                        FROM pg_catalog.pg_constraint WHERE conrelid = $1::pg_catalog.regclass
                        UNION ALL
                        SELECT pg_catalog.format('DROP TRIGGER %I ON %s', tgname, tgrelid::pg_catalog.regclass)
                        FROM pg_catalog.pg_trigger WHERE tgrelid = $1::pg_catalog.regclass
                        UNION ALL
                        SELECT pg_catalog.format('DROP STATISTICS %s.%I', stxnamespace::pg_catalog.regnamespace, stxname)
                        FROM pg_catalog.pg_statistic_ext WHERE stxrelid = $1::pg_catalog.regclass
                    ) drops(stmt)",
                    Some(1),
                    &[rule_table.as_str().into()],
                )?
                .first()
                .get_one::<&str>()?;
            let unused_columns = (field_columns.len()..MAX_RULE_COLUMNS)
                .map(|i| format!(", DROP COLUMN v{i}"))
                .join("");
            let renames = field_columns.iter().enumerate().map(|(i, column)| {
                format!("ALTER TABLE {rule_table} RENAME COLUMN v{i} TO {column}")
            });
            let rebuilt = std::iter::once(format!(
                "ALTER TABLE {rule_table} DROP COLUMN model, DROP COLUMN ptype{unused_columns}"
            ))
            .chain(renames)
            .chain(std::iter::once(format!(
                "ALTER TABLE {rule_table} ADD PRIMARY KEY ({primary_key})",
                primary_key = field_columns.join(", ")
            )));
            drop_stmt
                .into_iter()
                .try_for_each(|stmt| client.update(stmt, None, &[]).map(drop))?;
            rebuilt
                .chain(compiled.create_trigger_stmt_iter(ptype))
                .try_for_each(|stmt| client.update(&stmt, None, &[]).map(drop))?;
            // Indexes left after the constraints, all suggested by 0.3.0.
            let drop_index_stmt = client
                .select(
                    "SELECT 'DROP INDEX ' || pg_catalog.string_agg(indexrelid::pg_catalog.regclass::text, ', ')
                    FROM pg_catalog.pg_index WHERE indrelid = $1::pg_catalog.regclass AND NOT indisprimary",
                    Some(1),
                    &[rule_table.as_str().into()],
                )?
                .first()
                .get_one::<&str>()?;
            if let Some(stmt) = drop_index_stmt {
                client.update(stmt, None, &[])?;
            }
        }
        client.update(&format!("DROP TABLE {EXTSCHEMA}.rule_{model}"), None, &[])?;
        // The view is the model's, not a member of the extension, as refresh_model's objects.
        // SAFETY: Postgres globals, used by this backend's thread only.
        unsafe {
            crate::pg::scope(
                (
                    &raw mut pg_sys::creating_extension,
                    &raw mut pg_sys::CurrentExtensionObject,
                ),
                (false, pg_sys::InvalidOid),
                || client.update(&compiled.create_view_stmt(), None, &[]),
            )
        }?;
        Ok(())
    })
}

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
