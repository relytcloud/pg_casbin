//! pg_casbin: Casbin-compatible authorization in Postgres. Casbin models are compiled into SQL over
//! per-model rule partitions; `casbin.enforce` checks requests, and a planner hook inlines those
//! checks so the planner can join them with the rest of a query.
//!
//! Every `model` argument of the SQL functions defaults to the model named 'default'; it is a
//! literal, not a setting, so cached plans compiled against it cannot go stale.

#![feature(gen_blocks)]
// Unsafe fns are thin FFI wrappers; their bodies stay unsafe as in edition 2021.
#![allow(unsafe_op_in_unsafe_fn)]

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

/// Why a model config cannot be compiled.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("{0}")]
    Casbin(#[from] casbin::Error),
    #[error("missing definition \"{0}\"")]
    MissingDefinition(String),
    #[error("only a single \"{0}\" definition is supported")]
    MultipleDefinitions(String),
    #[error("policy definition p has {0} fields, at most {max} are supported", max = model::RULE_COLUMNS)]
    TooManyPolicyFields(usize),
    #[error("role definition {name} \"{value}\" is not supported")]
    UnsupportedRoleDefinition { name: String, value: String },
    #[error("policy effect {0} is not supported")]
    UnsupportedEffect(String),
    #[error("subjectPriority requires role definition g")]
    SubjectPriorityWithoutRoles,
    #[error("max_hierarchy_level must be at least 1")]
    MaxHierarchyLevel,
    #[error("role_domain_wildcard requires a role definition with a domain")]
    WildcardWithoutDomain,

    #[error("matcher function eval() is not supported")]
    Eval,
    #[error("cannot parse matcher: {0}")]
    ParseMatcher(#[from] rhai::ParseError),
    #[error("matcher must be a single expression")]
    NotSingleExpression,
    #[error("unknown identifier {0} in matcher")]
    UnknownIdentifier(String),
    #[error("attribute access in matcher (ABAC) is not supported")]
    AttributeAccess,
    #[error("matcher expression {0} is not supported")]
    UnsupportedExpression(String),
    #[error("matcher operator {0} is not supported")]
    UnsupportedOperator(String),
    #[error("matcher function {0}() is not supported")]
    UnsupportedFunction(String),
    #[error("`in` is only supported with an array literal")]
    InWithoutArray,
    #[error("{role}() takes {arity} arguments, got {got}")]
    RoleArity {
        role: String,
        arity: usize,
        got: usize,
    },
    #[error("expected a {want:?} expression in matcher, found {found:?}")]
    TypeMismatch {
        want: matcher::Ty,
        found: matcher::Ty,
    },
    #[error("cannot compare {0:?} with {1:?} in matcher")]
    IncomparableTypes(matcher::Ty, matcher::Ty),
}

/// Postgres helpers.
pub(crate) mod pg {
    use pgrx::FromDatum;
    use pgrx::pg_sys::{self, NodeTag};
    use pgrx::prelude::*;
    use pgrx::spi::SpiClient;
    use std::fmt::Display;

    /// Raises a Postgres ERROR for an `Err`.
    pub trait OrPgError<T> {
        fn or_pg_error(self) -> T;
    }

    impl<T, E: Display> OrPgError<T> for Result<T, E> {
        fn or_pg_error(self) -> T {
            self.unwrap_or_else(|e| error!("{e}"))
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
    /// privileges on casbin tables and cannot redirect name resolution.
    pub fn privileged<R>(f: impl FnOnce() -> R) -> R {
        let owner = crate::catalog::owner();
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
