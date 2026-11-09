//! pg_casbin: Casbin-compatible authorization in Postgres. Casbin models are compiled into SQL over
//! a rule table per model and rule type; `pgcasbin.enforce` checks requests, and a planner hook inlines those
//! checks so the planner can join them with the rest of a query.
//!
//! Every `model` argument of the SQL functions defaults to the model named 'default'; it is a
//! literal, not a setting, so cached plans compiled against it cannot go stale.

#![feature(gen_blocks)]
// Unsafe fns are thin FFI wrappers; their bodies stay unsafe as in edition 2021.
#![allow(unsafe_op_in_unsafe_fn)]

use pgrx::prelude::*;

#[cfg(feature = "pg_bench")]
mod bench;
mod candidates;
mod ddl;
#[cfg(any(test, feature = "pg_test"))]
mod differential_test;
mod matcher;
mod model;
mod pg;
mod rewrite;
mod roles;
mod rules;
mod upgrade;

::pgrx::pg_module_magic!(name, version);

extension_sql_file!("sql/bootstrap.sql", name = "bootstrap", bootstrap);
extension_sql_file!("sql/finalize.sql", name = "finalize", finalize);

#[pg_guard]
pub extern "C-unwind" fn _PG_init() {
    model::register_gucs();
    candidates::register_gucs();
    roles::register_gucs();
    model::register_relcache_callback();
    rewrite::register_syscache_callback();
    rewrite::register_planner_hook();
}

/// The extension's schema: `schema` in pg_casbin.control, `@extschema@` in its SQL scripts.
const EXTSCHEMA: &str = "pgcasbin";

/// Every error pg_casbin raises, as a Postgres ERROR with SQLSTATE 22000 like pgrx's `Err` returns.
#[derive(Debug, thiserror::Error)]
enum Error {
    // Models.
    #[error(
        "invalid model name \"{0}\": use at most 32 lowercase letters, digits and single underscores, \
         starting with a letter"
    )]
    InvalidModelName(String),
    #[error("model \"{0}\" already exists")]
    ModelExists(String),
    #[error("model \"{0}\" does not exist")]
    ModelNotFound(String),
    #[error(
        "could not serialize access: a concurrent transaction is changing role links of model \"{0}\""
    )]
    ConcurrentRoleChange(String),
    #[error("cannot compile model \"{name}\": {source}")]
    Config { name: String, source: model::Error },
    #[error(
        "extra columns of {ptype} must be column definitions only, as in CREATE TABLE: {columns}"
    )]
    InvalidExtraColumns { ptype: String, columns: String },

    // Requests.
    #[error("a request must be a one-dimensional array")]
    MultidimensionalRequest,
    #[error("model \"{model}\" expects {expected} request fields, got {got}")]
    RequestFields {
        model: String,
        expected: usize,
        got: usize,
    },
    #[error("model \"{model}\" has no definition \"{name}\"")]
    UnknownDefinition { model: String, name: String },
    #[error(
        "matcher of model \"{model}\" reads {field}, which enforce context ({context}) does not bind"
    )]
    UnboundMatcherField {
        model: String,
        context: String,
        field: String,
    },
    #[error("model \"{model}\" has no role definition \"{gtype}\"")]
    UnknownRoleDefinition { model: String, gtype: String },

    // Guides.
    #[error("guide \"{name}\" does not exist; guides: {names}")]
    UnknownGuide { name: String, names: String },

    // From pgrx.
    #[error(transparent)]
    Spi(#[from] pgrx::spi::Error),
    #[error(transparent)]
    Trigger(#[from] pgrx::PgTriggerError),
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

static GUIDES: phf::OrderedMap<&str, &str> = phf::phf_ordered_map! {
    "usage" => include_str!("../docs/usage.md"),
    "logical_replication" => include_str!("../docs/logical_replication.md"),
    "migrate_0_3_to_0_4" => include_str!("../docs/migrate_0_3_to_0_4.md"),
};

#[pg_extern(immutable, parallel_safe)]
fn guides() -> TableIterator<
    'static,
    (
        name!(name, &'static str),
        name!(brief, Option<&'static str>),
    ),
> {
    fn brief(guide: &str) -> Option<&str> {
        let front_matter = guide.strip_prefix("---\n")?.split("\n---\n").next()?;
        front_matter
            .lines()
            .find_map(|line| line.strip_prefix("brief:"))
            .map(str::trim)
    }

    TableIterator::new(GUIDES.entries().map(|(&name, &text)| (name, brief(text))))
}

#[pg_extern(immutable, parallel_safe)]
fn guide(name: default!(&str, "'usage'")) -> Result<&'static str, Error> {
    GUIDES
        .get(name)
        .copied()
        .ok_or_else(|| Error::UnknownGuide {
            name: name.to_owned(),
            names: GUIDES.keys().copied().collect::<Vec<_>>().join(", "),
        })
}

#[pg_extern(immutable, parallel_safe)]
fn usage_guide() -> &'static str {
    pgrx::pg_sys::panic::ErrorReport::new(
        PgSqlErrorCode::ERRCODE_WARNING_DEPRECATED_FEATURE,
        "usage_guide() is deprecated",
        "usage_guide",
    )
    .set_hint("Use pgcasbin.guide(), and pgcasbin.guides() for the other guides.")
    .report(PgLogLevel::NOTICE);
    GUIDES["usage"]
}
