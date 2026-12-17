//! Upgrades from older versions of pg_casbin, called by the upgrade scripts in sql/. Each is
//! deprecated and goes with the upgrades it serves in 1.0.0.
// The wrappers pg_extern generates call the deprecated functions.
#![allow(deprecated)]

use crate::model::Model;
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
