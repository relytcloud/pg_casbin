//! Postgres helpers.

use itertools::Itertools;
use pgrx::pg_sys::{self, NodeTag};
use pgrx::prelude::*;
use pgrx::spi::SpiClient;
use pgrx::{FromDatum, PgList};
use std::ffi::{CString, c_void};
use std::fmt::Display;

/// Raises `e` as a Postgres ERROR, as pgrx does for a `#[pg_extern]` returning `Err`.
fn raise(e: impl Display) -> ! {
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

/// Whether the transaction reads one snapshot throughout (REPEATABLE READ or SERIALIZABLE), which
/// cannot see what committed while it waited for a lock.
pub fn fixed_snapshot() -> bool {
    unsafe { pg_sys::XactIsoLevel >= pg_sys::XACT_REPEATABLE_READ as i32 }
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

/// Quotes text as a SQL string literal or identifier.
pub trait Quote {
    /// `it's` becomes `'it''s'`.
    fn quote_literal(&self) -> String;
    /// `sub` becomes `"sub"`; always quoted, unlike Postgres's `quote_ident`.
    fn quote_ident(&self) -> String;
}

impl Quote for str {
    fn quote_literal(&self) -> String {
        format!("'{escaped}'", escaped = self.replace('\'', "''"))
    }

    fn quote_ident(&self) -> String {
        format!("\"{escaped}\"", escaped = self.replace('"', "\"\""))
    }
}

/// Whether `columns` is a list of column definitions and nothing else, as in
/// `CREATE TABLE t (columns)`. Raises the syntax error if it does not parse.
pub fn is_column_list(columns: &str) -> bool {
    let Ok(sql) = CString::new(format!("CREATE TABLE t ({columns})")) else {
        return false;
    };
    unsafe {
        let stmts = PgList::<pg_sys::RawStmt>::from_pg(pg_sys::raw_parser(
            sql.as_ptr(),
            pg_sys::RawParseMode::RAW_PARSE_DEFAULT,
        ));
        let Ok(stmt) = stmts.iter_ptr().exactly_one() else {
            return false;
        };
        let create = (*stmt).stmt;
        if !is_node(create, NodeTag::T_CreateStmt) {
            return false;
        }
        let create_stmt = &*create.cast::<pg_sys::CreateStmt>();
        create_stmt.inhRelations.is_null()
            && create_stmt.partbound.is_null()
            && create_stmt.partspec.is_null()
            && create_stmt.ofTypename.is_null()
            && create_stmt.constraints.is_null()
            && create_stmt.options.is_null()
            && create_stmt.oncommit == pg_sys::OnCommitAction::ONCOMMIT_NOOP
            && create_stmt.tablespacename.is_null()
            && create_stmt.accessMethod.is_null()
            && PgList::<pg_sys::Node>::from_pg(create_stmt.tableElts)
                .iter_ptr()
                .all(|e| is_node(e, NodeTag::T_ColumnDef))
    }
}

pub unsafe fn is_node(node: *mut pg_sys::Node, tag: NodeTag) -> bool {
    node.as_ref().is_some_and(|node| node.type_ == tag)
}

/// Whether `found` holds for a node of the expression or query tree `node`, subqueries included.
/// Nodes below one it holds for are not visited.
pub unsafe fn any_node<F: FnMut(*mut pg_sys::Node) -> bool>(
    node: *mut pg_sys::Node,
    mut found: F,
) -> bool {
    #[pg_guard]
    unsafe extern "C-unwind" fn walk<F: FnMut(*mut pg_sys::Node) -> bool>(
        node: *mut pg_sys::Node,
        found: *mut c_void,
    ) -> bool {
        let Some(n) = node.as_ref() else {
            return false;
        };
        (*found.cast::<F>())(node)
            || match n.type_ {
                NodeTag::T_Query => {
                    pg_sys::query_tree_walker_impl(node.cast(), Some(walk::<F>), found, 0)
                }
                _ => pg_sys::expression_tree_walker_impl(node, Some(walk::<F>), found),
            }
    }

    walk::<F>(node, (&raw mut found).cast())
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

/// The oid of relation `qualified`, an unquoted `schema.name` of an existing relation.
pub fn relation_oid(qualified: &str) -> pg_sys::Oid {
    let (schema, name) = qualified.split_once('.').expect("qualified name");
    let (schema, name) = (CString::new(schema).unwrap(), CString::new(name).unwrap());
    let oid = unsafe {
        pg_sys::get_relname_relid(
            name.as_ptr(),
            pg_sys::get_namespace_oid(schema.as_ptr(), false),
        )
    };
    assert_ne!(oid, pg_sys::InvalidOid, "relation {qualified} exists");
    oid
}

/// Runs `f` as the owner of pgcasbin.model, role pgcasbin_owner, with a fixed search_path, so
/// callers need no privileges on pgcasbin tables and cannot redirect name resolution.
pub fn privileged<R>(f: impl FnOnce() -> R) -> R {
    let (_, owner) = crate::model::model_relid_and_owner();
    unsafe {
        let (mut user_id, mut security_context) = (pg_sys::InvalidOid, 0);
        pg_sys::GetUserIdAndSecContext(&mut user_id, &mut security_context);
        pg_sys::SetUserIdAndSecContext(
            owner,
            security_context | pg_sys::SECURITY_LOCAL_USERID_CHANGE as i32,
        );
        let nest_level = pg_sys::NewGUCNestLevel();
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
        let result = f();
        pg_sys::AtEOXact_GUC(true, nest_level);
        pg_sys::SetUserIdAndSecContext(user_id, security_context);
        result
    }
}

/// pgrx's `Spi` connections, run as role pgcasbin_owner; see `privileged`.
pub struct Spi;

impl Spi {
    pub fn privileged_connect_mut<R>(f: impl FnOnce(&mut SpiClient<'_>) -> R) -> R {
        privileged(|| pgrx::spi::Spi::connect_mut(f))
    }
}

/// Global variables (raw pointers to them) that `scope` sets for a while: a pointer or a pair of
/// them.
pub trait Globals: Copy {
    type Values: Copy;
    /// Writes `values`, returning the previous ones.
    unsafe fn replace(self, values: Self::Values) -> Self::Values;
}

impl<T: Copy> Globals for *mut T {
    type Values = T;
    unsafe fn replace(self, value: T) -> T {
        unsafe { std::ptr::replace(self, value) }
    }
}

impl<A: Globals, B: Globals> Globals for (A, B) {
    type Values = (A::Values, B::Values);
    unsafe fn replace(self, (a, b): Self::Values) -> Self::Values {
        unsafe { (self.0.replace(a), self.1.replace(b)) }
    }
}

/// Runs `f` with `globals` set to `values`, restoring their previous values after, also when `f`
/// returns early or raises an error.
///
/// # Safety
/// `globals` must point to valid variables that only this backend's thread accesses.
pub unsafe fn scope<G: Globals, R>(globals: G, values: G::Values, f: impl FnOnce() -> R) -> R {
    struct Restore<G: Globals>(G, G::Values);
    impl<G: Globals> Drop for Restore<G> {
        fn drop(&mut self) {
            unsafe { self.0.replace(self.1) };
        }
    }
    let _restore = Restore(globals, unsafe { globals.replace(values) });
    f()
}
