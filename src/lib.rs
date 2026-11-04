//! pg_casbin: Casbin-compatible authorization in Postgres. Casbin models are compiled into SQL over
//! per-model rule partitions; `pgcasbin.enforce` checks requests, and a planner hook inlines those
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
mod ddl;
#[cfg(any(test, feature = "pg_test"))]
mod differential_test;
mod ivm;
mod matcher;
mod model;
mod rewrite;
mod rules;

::pgrx::pg_module_magic!(name, version);

extension_sql_file!("sql/bootstrap.sql", name = "bootstrap", bootstrap);
extension_sql_file!("sql/finalize.sql", name = "finalize", finalize);

#[pg_guard]
pub extern "C-unwind" fn _PG_init() {
    model::register_relcache_callback();
    rewrite::register_syscache_callback();
    rewrite::register_planner_hook();
}

/// docs/usage.md: `select pgcasbin.usage_guide();`
#[pg_extern(immutable, parallel_safe)]
fn usage_guide() -> &'static str {
    include_str!("../docs/usage.md")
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
    #[error("model \"{0}\" was compiled by an older pg_casbin; run pgcasbin.refresh_model('{0}')")]
    OutdatedModel(String),
    #[error(
        "could not serialize access: a concurrent transaction is changing role links of model \"{0}\""
    )]
    ConcurrentRoleChange(String),
    #[error("cannot compile model \"{name}\": {source}")]
    Config { name: String, source: model::Error },

    // Requests and rules.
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
    #[error("model \"{model}\" has no rule type \"{ptype}\"")]
    UnknownRuleType { model: String, ptype: String },
    #[error("{ptype} is a role definition of model \"{model}\", not a policy type")]
    NotPolicyType { model: String, ptype: String },
    #[error("{ptype} is a policy type of model \"{model}\", not a role definition")]
    NotRoleDefinition { model: String, ptype: String },
    #[error("model \"{model}\" has no role definition \"{gtype}\"")]
    UnknownRoleDefinition { model: String, gtype: String },
    #[error("{ptype} rules take 1 to {arity} fields, got {got}")]
    RuleFields {
        ptype: String,
        arity: usize,
        got: usize,
    },
    #[error("rule fields must not be NULL")]
    NullRuleField,
    #[error(
        "field_index {field_index} with {count} values is out of range for {ptype} ({arity} fields)"
    )]
    FieldIndexOutOfRange {
        field_index: i32,
        count: usize,
        ptype: String,
        arity: usize,
    },
    #[error("field values must not be NULL")]
    NullFieldValue,
    #[error("rules must be a one- or two-dimensional array")]
    RulesArrayDimensions,
    #[error("rule has no field \"{key}\"; its fields are: {}", fields.join(", "))]
    UnknownRuleField { key: String, fields: Vec<String> },

    // From pgrx and serde.
    #[error(transparent)]
    Spi(#[from] pgrx::spi::Error),
    #[error(transparent)]
    Trigger(#[from] pgrx::PgTriggerError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

/// Postgres helpers.
pub(crate) mod pg {
    use pgrx::FromDatum;
    use pgrx::pg_sys::{self, NodeTag};
    use pgrx::prelude::*;
    use pgrx::spi::SpiClient;
    use std::fmt::Display;

    /// Raises `e` as a Postgres ERROR, as pgrx does for a `#[pg_extern]` returning `Err`.
    pub fn raise(e: impl Display) -> ! {
        ereport!(ERROR, PgSqlErrorCode::ERRCODE_DATA_EXCEPTION, e.to_string());
    }

    /// Raises `e` with SQLSTATE 40001, which tells clients to retry the transaction.
    pub fn raise_serialization_failure(e: impl Display) -> ! {
        ereport!(
            ERROR,
            PgSqlErrorCode::ERRCODE_T_R_SERIALIZATION_FAILURE,
            e.to_string()
        );
    }

    /// Raises a Postgres ERROR for an `Err`.
    pub trait UnwrapOrPgError<T> {
        fn unwrap_or_pg_error(self) -> T;
    }

    impl<T, E: Display> UnwrapOrPgError<T> for Result<T, E> {
        fn unwrap_or_pg_error(self) -> T {
            self.unwrap_or_else(|e| raise(e))
        }
    }

    /// Raises a Postgres ERROR for `false` or `None`.
    pub trait OkOrPgError {
        type Output;
        fn ok_or_pg_error(self, err: impl FnOnce() -> crate::Error) -> Self::Output;
    }

    impl OkOrPgError for bool {
        type Output = ();
        fn ok_or_pg_error(self, err: impl FnOnce() -> crate::Error) {
            if !self {
                raise(err())
            }
        }
    }

    impl<T> OkOrPgError for Option<T> {
        type Output = T;
        fn ok_or_pg_error(self, err: impl FnOnce() -> crate::Error) -> T {
            self.unwrap_or_else(|| raise(err()))
        }
    }

    /// Quotes text as a SQL string literal: `it's` becomes `'it''s'`.
    pub trait Quote {
        fn quoted(&self) -> String;
    }

    impl Quote for str {
        fn quoted(&self) -> String {
            format!("'{}'", self.replace('\'', "''"))
        }
    }

    pub unsafe fn is_node(node: *mut pg_sys::Node, tag: NodeTag) -> bool {
        !node.is_null() && (*node).type_ == tag
    }

    /// The value of a non-NULL text constant.
    pub unsafe fn text_const(node: *mut pg_sys::Node) -> Option<String> {
        if !is_node(node, NodeTag::T_Const) {
            return None;
        }
        let c = node as *mut pg_sys::Const;
        if (*c).constisnull || (*c).consttype != pg_sys::TEXTOID {
            return None;
        }
        String::from_datum((*c).constvalue, false)
    }

    /// Runs `f` as the extension owner with a fixed search_path, so callers need no
    /// privileges on pgcasbin tables and cannot redirect name resolution.
    pub fn privileged<R>(f: impl FnOnce() -> R) -> R {
        let (_, owner) = crate::model::model_relid_and_owner();
        unsafe {
            let (mut uid, mut ctx) = (pg_sys::InvalidOid, 0);
            pg_sys::GetUserIdAndSecContext(&mut uid, &mut ctx);
            pg_sys::SetUserIdAndSecContext(
                owner,
                ctx | pg_sys::SECURITY_LOCAL_USERID_CHANGE as i32,
            );
            let nest = pg_sys::NewGUCNestLevel();
            pg_sys::set_config_option(
                c"search_path".as_ptr(),
                c"pg_catalog, pg_temp".as_ptr(),
                pg_sys::GucContext::PGC_USERSET,
                pg_sys::GucSource::PGC_S_SESSION,
                pg_sys::GucAction::GUC_ACTION_SAVE,
                true,
                0,
                false,
            );
            let r = f();
            pg_sys::AtEOXact_GUC(true, nest);
            pg_sys::SetUserIdAndSecContext(uid, ctx);
            r
        }
    }

    /// pgrx's `Spi` connections, run as the extension owner; see `privileged`.
    pub struct Spi;

    impl Spi {
        pub fn privileged_connect_mut<R>(f: impl FnOnce(&mut SpiClient<'_>) -> R) -> R {
            privileged(|| pgrx::spi::Spi::connect_mut(f))
        }
    }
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
