//! casbin.enforce, and its inlining as the model's decision expression by the planner hook.
//! Callers need no privileges on the rule tables.

use crate::Error;
use crate::catalog;
use crate::hook::function_is;
use crate::pg::{OrPgError, is_node, text_const};
use pgrx::pg_sys::{self, NodeTag, Oid};
use pgrx::prelude::*;
use pgrx::{FromDatum, IntoDatum, PgList};
use std::ffi::{CString, c_int, c_void};
use std::ptr::null_mut;

pub(crate) unsafe fn enforce_call(node: *mut pg_sys::Node) -> Option<*mut pg_sys::FuncExpr> {
    let call = node as *mut pg_sys::FuncExpr;
    (is_node(node, NodeTag::T_FuncExpr) && function_is((*call).funcid, &["enforce"]))
        .then_some(call)
}

/// Replaces casbin.enforce(request, 'model') by the model's decision expression.
pub(crate) unsafe fn rewrite_enforce(call: *mut pg_sys::FuncExpr) -> Option<*mut pg_sys::Node> {
    let args = PgList::<pg_sys::Node>::from_pg((*call).args);
    let model = text_const(args.get_ptr(1)?)?;
    // The request expressions: an ARRAY[...] constructor or a constant array.
    let node = args.get_ptr(0)?;
    let elems: Vec<*mut pg_sys::Node> = if is_node(node, NodeTag::T_ArrayExpr) {
        let arr = node as *mut pg_sys::ArrayExpr;
        if (*arr).multidims {
            return None;
        }
        PgList::<pg_sys::Node>::from_pg((*arr).elements)
            .iter_ptr()
            .collect()
    } else {
        if !is_node(node, NodeTag::T_Const) || (*(node as *mut pg_sys::Const)).constisnull {
            return None;
        }
        let values =
            Vec::<Option<String>>::from_datum((*(node as *mut pg_sys::Const)).constvalue, false)?;
        values
            .into_iter()
            .map(|v| {
                let (datum, null) = match v.and_then(String::into_datum) {
                    Some(d) => (d, false),
                    None => (pg_sys::Datum::from(0usize), true),
                };
                pg_sys::makeConst(
                    pg_sys::TEXTOID,
                    -1,
                    pg_sys::DEFAULT_COLLATION_OID,
                    -1,
                    datum,
                    null,
                    false,
                )
                .cast()
            })
            .collect()
    };
    let m = catalog::try_model(&model)?;
    if elems.len() != m.c.request.len()
        || elems.iter().any(|e| pg_sys::contain_volatile_functions(*e))
    {
        return None;
    }
    let sql = CString::new(m.c.check()).expect("no NUL in SQL");
    let sql = pg_sys::pstrdup(sql.as_ptr());
    let types = vec![pg_sys::TEXTOID; elems.len()];
    let raw = PgList::<pg_sys::RawStmt>::from_pg(pg_sys::pg_parse_query(sql)).get_ptr(0)?;
    let q = pg_sys::parse_analyze_fixedparams(
        raw,
        sql,
        types.as_ptr(),
        types.len() as c_int,
        null_mut(),
    );
    let expr = (*PgList::<pg_sys::TargetEntry>::from_pg((*q).targetList).get_ptr(0)?).expr
        as *mut pg_sys::Node;
    // Rule tables read by the inserted subqueries are checked as the extension owner, as
    // casbin.enforce() itself reads them.
    unsafe extern "C-unwind" fn check_as_owner(
        node: *mut pg_sys::Node,
        owner: *mut c_void,
    ) -> bool {
        if node.is_null() {
            return false;
        }
        if is_node(node, NodeTag::T_Query) {
            let q = node as *mut pg_sys::Query;
            for info in PgList::<pg_sys::RTEPermissionInfo>::from_pg((*q).rteperminfos).iter_ptr() {
                (*info).checkAsUser = *(owner as *const Oid);
            }
            return pg_sys::query_tree_walker_impl(q, Some(check_as_owner), owner, 0);
        }
        pg_sys::expression_tree_walker_impl(node, Some(check_as_owner), owner)
    }
    let mut owner = catalog::owner();
    check_as_owner(expr, &mut owner as *mut Oid as *mut c_void);
    let mut sub = Substitution {
        elems: &elems,
        depth: 0,
    };
    let expr = substitute(expr, &mut sub as *mut Substitution as *mut c_void);
    // enforce() is false, never NULL, when a request field is NULL.
    let mut conds = PgList::<pg_sys::Node>::new();
    for e in &elems {
        if is_node(*e, NodeTag::T_Const) && !(*(*e as *mut pg_sys::Const)).constisnull {
            continue;
        }
        let test =
            pg_sys::palloc0(std::mem::size_of::<pg_sys::NullTest>()) as *mut pg_sys::NullTest;
        (*test).xpr.type_ = NodeTag::T_NullTest;
        (*test).arg = pg_sys::copyObjectImpl((*e).cast()).cast();
        (*test).nulltesttype = pg_sys::NullTestType::IS_NOT_NULL;
        (*test).location = -1;
        conds.push(test.cast());
    }
    if conds.is_empty() {
        return Some(expr);
    }
    conds.push(expr);
    Some(pg_sys::makeBoolExpr(pg_sys::BoolExprType::AND_EXPR, conds.into_pg(), -1).cast())
}

struct Substitution<'a> {
    elems: &'a [*mut pg_sys::Node],
    depth: u32,
}

/// Replaces parameters $1..$n by the request expressions, adjusting their outer references
/// for the subquery level they land in.
#[pg_guard]
unsafe extern "C-unwind" fn substitute(
    node: *mut pg_sys::Node,
    cx: *mut c_void,
) -> *mut pg_sys::Node {
    if node.is_null() {
        return node;
    }
    let sub = &mut *(cx as *mut Substitution);
    if is_node(node, NodeTag::T_Param) {
        let param = node as *mut pg_sys::Param;
        if (*param).paramkind == pg_sys::ParamKind::PARAM_EXTERN {
            let e = pg_sys::copyObjectImpl(sub.elems[(*param).paramid as usize - 1].cast())
                as *mut pg_sys::Node;
            if sub.depth > 0 {
                pg_sys::IncrementVarSublevelsUp(e, sub.depth as c_int, 0);
            }
            return e;
        }
    }
    if is_node(node, NodeTag::T_Query) {
        sub.depth += 1;
        let q = pg_sys::query_tree_mutator_impl(node.cast(), Some(substitute), cx, 0);
        sub.depth -= 1;
        return q.cast();
    }
    pg_sys::expression_tree_mutator_impl(node, Some(substitute), cx)
}

/// Casbin's enforce(): `request` follows request_definition order; a NULL field yields false.
/// With a constant model, the planner hook inlines the model's decision expression instead
/// (expr in casbin.model), so the planner can join it with the rest of the query.
///   where casbin.enforce(array[$sub, ds.id, 'read'])
///   where casbin.enforce(array[$sub, $dom, ds.id, 'read'], 'docs')
#[pg_extern(stable, parallel_safe, cost = 1000)]
fn enforce(request: Option<Array<&str>>, model: default!(Option<&str>, "'default'")) -> bool {
    let (Some(request), Some(model)) = (request, model) else {
        return false;
    };
    let vals: Option<Vec<&str>> = request.iter().collect();
    let Some(vals) = vals else { return false };
    crate::pg::privileged(|| {
        let m = catalog::model(model);
        (vals.len() == m.c.request.len())
            .ok_or_else(|| Error::RequestFields {
                model: model.to_owned(),
                expected: m.c.request.len(),
                got: vals.len(),
            })
            .or_pg_error();
        m.check(&vals)
    })
}

/// Casbin's built-in matching functions, evaluated by casbin-rs; compiled matchers call it for
/// built-ins without a native SQL form.
#[pg_extern(immutable, parallel_safe)]
fn casbin_match(function: &str, key: &str, pattern: &str) -> bool {
    use casbin::function_map::*;
    match function {
        "keyMatch" => key_match(key, pattern),
        "keyMatch2" => key_match2(key, pattern),
        "keyMatch3" => key_match3(key, pattern),
        "keyMatch4" => key_match4(key, pattern),
        "keyMatch5" => key_match5(key, pattern),
        "regexMatch" => regex_match(key, pattern),
        "globMatch" => glob_match(key, pattern),
        "ipMatch" => ip_match(key, pattern),
        _ => Err(Error::UnknownCasbinFunction(function.to_owned())).or_pg_error(),
    }
}
