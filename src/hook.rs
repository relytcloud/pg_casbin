//! Planner hook, for calls whose model argument is a constant:
//! * `casbin.enforce(request, model)` is replaced by the model's compiled decision expression with
//!   the request expressions substituted, so the planner can turn it into semi/anti-joins;
//! * a `casbin.get_policy`/`casbin.get_role` call in FROM is replaced by a subquery over the model's
//!   rules that also exposes `v0..vN`, and `p ->> 'field'` and `p @> '{"field": "value"}'` on its
//!   output are rewritten into those columns, so filters reach the rule table's indexes.
//!
//! Anything else keeps the plain functions.


use crate::enforce::{enforce_call, rewrite_enforce};
use crate::get_policy::{policy_call, replace_rte, rewrite_op};
use pgrx::pg_sys::{self, NodeTag, Oid};
use pgrx::prelude::*;
use pgrx::{FromDatum, PgList};
use std::ffi::{c_char, c_int, c_void, CStr};
use std::ptr::null_mut;

static mut PREV: pg_sys::planner_hook_type = None;

pub fn register() {
    unsafe {
        PREV = pg_sys::planner_hook;
        pg_sys::planner_hook = Some(planner);
    }
}

#[pg_guard]
unsafe extern "C-unwind" fn planner(
    parse: *mut pg_sys::Query,
    query_string: *const c_char,
    cursor_options: c_int,
    bound_params: pg_sys::ParamListInfo,
) -> *mut pg_sys::PlannedStmt {
    if find(parse.cast(), null_mut()) {
        rewrite_query(parse, &[]);
    }
    match PREV {
        Some(prev) => prev(parse, query_string, cursor_options, bound_params),
        None => pg_sys::standard_planner(parse, query_string, cursor_options, bound_params),
    }
}

/// A rewritten FROM item: range table index `rti`, `depth` query levels up.
#[derive(Clone)]
pub(crate) struct Target {
    pub(crate) depth: u32,
    pub(crate) rti: u32,
    pub(crate) fields: Vec<String>,
}

pub(crate) unsafe fn is_node(node: *mut pg_sys::Node, tag: NodeTag) -> bool {
    !node.is_null() && (*node).type_ == tag
}

pub(crate) unsafe fn function_is(funcid: Oid, names: &[&str]) -> bool {
    let name = pg_sys::get_func_name(funcid);
    let nsp = pg_sys::get_namespace_name(pg_sys::get_func_namespace(funcid));
    !name.is_null()
        && !nsp.is_null()
        && CStr::from_ptr(nsp).to_bytes() == b"casbin"
        && names.iter().any(|n| CStr::from_ptr(name).to_bytes() == n.as_bytes())
}

/// Whether the query tree contains a call that may be rewritten.
unsafe extern "C-unwind" fn find(node: *mut pg_sys::Node, cx: *mut c_void) -> bool {
    if node.is_null() {
        return false;
    }
    if is_node(node, NodeTag::T_RangeTblEntry) {
        return policy_call(node.cast()).is_some();
    }
    if enforce_call(node).is_some() {
        return true;
    }
    if is_node(node, NodeTag::T_Query) {
        return pg_sys::query_tree_walker_impl(node.cast(), Some(find), cx, pg_sys::QTW_EXAMINE_RTES_BEFORE as c_int);
    }
    pg_sys::expression_tree_walker_impl(node, Some(find), cx)
}

pub(crate) unsafe fn text_const(node: *mut pg_sys::Node) -> Option<String> {
    if !is_node(node, NodeTag::T_Const) {
        return None;
    }
    let c = node as *mut pg_sys::Const;
    if (*c).constisnull || (*c).consttype != pg_sys::TEXTOID {
        return None;
    }
    String::from_datum((*c).constvalue, false)
}

struct Ctx {
    targets: Vec<Target>,
    /// Set when subqueries were inserted into this query level.
    sublinks: bool,
}

unsafe fn rewrite_query(q: *mut pg_sys::Query, outer: &[Target]) {
    let mut targets: Vec<Target> = outer.iter().map(|t| Target { depth: t.depth + 1, ..t.clone() }).collect();
    let rtable = PgList::<pg_sys::RangeTblEntry>::from_pg((*q).rtable);
    for (i, rte) in rtable.iter_ptr().enumerate() {
        if let Some(fields) = replace_rte(rte) {
            targets.push(Target { depth: 0, rti: i as u32 + 1, fields });
        }
    }
    let mut cx = Ctx { targets, sublinks: false };
    let cxp = &mut cx as *mut Ctx as *mut c_void;
    pg_sys::query_tree_mutator_impl(q, Some(mutate), cxp, pg_sys::QTW_DONT_COPY_QUERY as c_int);
    if cx.sublinks {
        (*q).hasSubLinks = true;
    }
}

#[pg_guard]
unsafe extern "C-unwind" fn mutate(node: *mut pg_sys::Node, cx: *mut c_void) -> *mut pg_sys::Node {
    if node.is_null() {
        return node;
    }
    let ctx = &mut *(cx as *mut Ctx);
    if is_node(node, NodeTag::T_Query) {
        rewrite_query(node.cast(), &ctx.targets);
        return node;
    }
    if let Some(call) = enforce_call(node) {
        if let Some(new) = rewrite_enforce(call) {
            ctx.sublinks = true;
            return new;
        }
    }
    if is_node(node, NodeTag::T_OpExpr) {
        if let Some(new) = rewrite_op(node.cast(), &ctx.targets) {
            return new;
        }
    }
    pg_sys::expression_tree_mutator_impl(node, Some(mutate), cx)
}

