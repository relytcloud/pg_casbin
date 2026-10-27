use pgrx::prelude::*;

mod api;
mod catalog;
mod compile;
mod hook;
mod policy;
mod translate;

#[cfg(any(test, feature = "pg_test"))]
mod differential;

::pgrx::pg_module_magic!(name, version);

extension_sql_file!("../sql/pg_rbac--1.0.0.sql", name = "interface", bootstrap);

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
        vec!["session_preload_libraries = 'pg_rbac'"]
    }
}
