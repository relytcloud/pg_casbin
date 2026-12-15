//! Wrappers of pgcasbin.enforce(): SQL functions of the application that return a call of it, such
//! as `i_can_do(obj, act)` checking `current_user`. Postgres inlines such a function while it
//! plans, after the planner hook has rewritten the calls it saw, so the hook inlines them first.

use super::is_enforce;
use crate::pg::{any_node, is_node};
use pgrx::pg_sys::{self, NodeTag, Oid};
use pgrx::prelude::*;
use pgrx::{PgBox, PgList};
use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void};
use std::ptr::null_mut;

thread_local! {
    /// Whether a function is a wrapper (see `calls_wrapper`), by its oid.
    static WRAPS_ENFORCE: RefCell<HashMap<Oid, bool>> = RefCell::default();
}

/// Forgets what is known of functions, as pg_proc changed.
pub(super) fn forget() {
    WRAPS_ENFORCE.with_borrow_mut(HashMap::clear);
}

/// A parameter of the type of `arg`, to inline a call without evaluating its arguments.
unsafe fn make_param_like(arg: *mut pg_sys::Node, id: usize) -> *mut pg_sys::Node {
    let mut param = PgBox::<pg_sys::Param>::alloc_node(NodeTag::T_Param);
    param.paramkind = pg_sys::ParamKind::PARAM_EXTERN;
    param.paramid = id as c_int;
    param.paramtype = pg_sys::exprType(arg);
    param.paramtypmod = -1;
    param.paramcollid = pg_sys::exprCollation(arg);
    param.location = -1;
    param.into_pg().cast()
}

/// Whether `call` is of a wrapper: a function of the application that Postgres inlines to an
/// expression calling pgcasbin.enforce(), whatever its arguments.
unsafe fn calls_wrapper(call: *mut pg_sys::FuncExpr) -> bool {
    let function = (*call).funcid;
    if function.to_u32() < pg_sys::FirstNormalObjectId || is_enforce(call.cast()) {
        return false;
    }
    if let Some(wraps) = WRAPS_ENFORCE.with_borrow(|wraps| wraps.get(&function).copied()) {
        return wraps;
    }
    // An immutable function wraps no stable one, and inlining its call may evaluate it.
    if pg_sys::func_volatile(function) == pg_sys::PROVOLATILE_IMMUTABLE as c_char {
        return false;
    }
    let probe = pg_sys::copyObjectImpl(call.cast()).cast::<pg_sys::FuncExpr>();
    (*probe).args = PgList::<pg_sys::Node>::from_pg((*call).args)
        .iter_ptr()
        .enumerate()
        .map(|(i, arg)| {
            let param = make_param_like(arg, i + 1);
            if is_node(arg, NodeTag::T_NamedArgExpr) {
                let named = pg_sys::copyObjectImpl(arg.cast()).cast::<pg_sys::NamedArgExpr>();
                (*named).arg = param.cast();
                named.cast()
            } else {
                param
            }
        })
        .fold(null_mut(), |args, arg: *mut pg_sys::Node| {
            pg_sys::lappend(args, arg.cast())
        });
    let wraps = any_node(
        pg_sys::eval_const_expressions(null_mut(), probe.cast()),
        |node| is_enforce(node),
    );
    WRAPS_ENFORCE.with_borrow_mut(|wraps_enforce| wraps_enforce.insert(function, wraps));
    wraps
}

/// `node` as Postgres inlines it, if it is a call of a wrapper.
unsafe fn inlined(node: *mut pg_sys::Node) -> Option<*mut pg_sys::Node> {
    (is_node(node, NodeTag::T_FuncExpr) && calls_wrapper(node.cast()))
        .then(|| pg_sys::eval_const_expressions(null_mut(), node))
        .filter(|&inlined| any_node(inlined, |node| is_enforce(node)))
}

/// Inlines the calls of wrappers in `query` and its subqueries.
pub(super) unsafe fn inline_calls(query: *mut pg_sys::Query) {
    if any_node(query.cast(), |node| inlined(node).is_some()) {
        pg_sys::query_tree_mutator_impl(
            query,
            Some(inline_call),
            null_mut(),
            pg_sys::QTW_DONT_COPY_QUERY as c_int,
        );
    }
}

#[pg_guard]
unsafe extern "C-unwind" fn inline_call(
    node: *mut pg_sys::Node,
    context: *mut c_void,
) -> *mut pg_sys::Node {
    if node.is_null() {
        return node;
    }
    if is_node(node, NodeTag::T_Query) {
        return pg_sys::query_tree_mutator_impl(node.cast(), Some(inline_call), context, 0).cast();
    }
    pg_sys::expression_tree_mutator_impl(inlined(node).unwrap_or(node), Some(inline_call), context)
}
