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
    let c = Model::new_from_cached(model)?
        .ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
    Spi::connect_mut(|client| -> Result<(), crate::Error> {
        for ptype in c.ptypes() {
            let rule_table = c.rule_table(ptype);
            let field_columns = c.field_columns(ptype);
            client.update(
                &format!("ALTER TABLE {EXTSCHEMA}.rule_{model} DETACH PARTITION {rule_table}"),
                None,
                &[],
            )?;
            // The old key, check, triggers and statistics.
            let drops = client
                .select(
                    "SELECT pg_catalog.format('ALTER TABLE %s DROP CONSTRAINT %I', conrelid::pg_catalog.regclass, conname)
                    FROM pg_catalog.pg_constraint WHERE conrelid = $1::pg_catalog.regclass
                    UNION ALL
                    SELECT pg_catalog.format('DROP TRIGGER %I ON %s', tgname, tgrelid::pg_catalog.regclass)
                    FROM pg_catalog.pg_trigger WHERE tgrelid = $1::pg_catalog.regclass
                    UNION ALL
                    SELECT pg_catalog.format('DROP STATISTICS %s.%I', stxnamespace::pg_catalog.regnamespace, stxname)
                    FROM pg_catalog.pg_statistic_ext WHERE stxrelid = $1::pg_catalog.regclass",
                    None,
                    &[rule_table.as_str().into()],
                )?
                .map(|row| row.get::<String>(1).map(Option::unwrap_or_default))
                .collect::<Result<Vec<_>, _>>()?;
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
            for stmt in drops
                .into_iter()
                .chain(rebuilt)
                .chain(c.create_trigger_stmt_iter(ptype))
            {
                client.update(&stmt, None, &[])?;
            }
            // Indexes left after the constraints, all suggested by 0.3.0.
            let index_drops = client
                .select(
                    "SELECT pg_catalog.format('DROP INDEX %s', indexrelid::pg_catalog.regclass)
                    FROM pg_catalog.pg_index WHERE indrelid = $1::pg_catalog.regclass AND NOT indisprimary",
                    None,
                    &[rule_table.as_str().into()],
                )?
                .map(|row| row.get::<String>(1).map(Option::unwrap_or_default))
                .collect::<Result<Vec<_>, _>>()?;
            for stmt in index_drops {
                client.update(&stmt, None, &[])?;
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
                || client.update(&c.create_view_stmt(), None, &[]),
            )
        }?;
        Ok(())
    })
}
