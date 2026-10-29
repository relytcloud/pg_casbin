//! pg_casbin: Casbin-compatible authorization in Postgres. Casbin models are compiled into SQL over
//! per-model rule partitions; `casbin.enforce` checks requests, and a planner hook inlines those
//! checks so the planner can join them with the rest of a query.
//!
//! Every `model` argument of the SQL functions defaults to the model named 'default'; it is a
//! literal, not a setting, so cached plans compiled against it cannot go stale.

use pgrx::prelude::*;

mod catalog;
mod ddl;
mod decision;
mod enforce;
mod get_policy;
mod hook;
mod matcher;
mod model;
mod rules;

#[cfg(any(test, feature = "pg_test"))]
mod differential;

::pgrx::pg_module_magic!(name, version);

extension_sql_file!("sql/bootstrap.sql", name = "bootstrap", bootstrap);
extension_sql_file!("sql/finalize.sql", name = "finalize", finalize);

#[pg_guard]
pub extern "C-unwind" fn _PG_init() {
    catalog::register_invalidation();
    hook::register();
}

/// This module is required by `cargo pgrx test` invocations.
/// It must be visible at the root of your extension crate.
#[cfg(test)]
pub mod pg_test {
    pub fn setup(_options: Vec<&str>) {}

    #[must_use]
    pub fn postgresql_conf_options() -> Vec<&'static str> {
        vec!["session_preload_libraries = 'pg_casbin'"]
    }
}
