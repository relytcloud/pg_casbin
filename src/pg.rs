//! Postgres helpers.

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
        pg_sys::SetUserIdAndSecContext(owner, ctx | pg_sys::SECURITY_LOCAL_USERID_CHANGE as i32);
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
