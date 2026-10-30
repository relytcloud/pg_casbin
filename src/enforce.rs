//! casbin.enforce, and its inlining as the model's decision expression by the planner hook.
//! Callers need no privileges on the rule tables.

use crate::Error;
use crate::hook::function_is;
use crate::model::Model;
use crate::pg::{OrPgError, Quote, is_node, text_const};
use pgrx::pg_sys::{self, NodeTag, Oid};
use pgrx::prelude::*;
use pgrx::{FromDatum, IntoDatum, PgList};
use std::ffi::{CString, c_int, c_void};
use std::ptr::null_mut;
use std::rc::Rc;

pub(crate) unsafe fn enforce_call(node: *mut pg_sys::Node) -> Option<*mut pg_sys::FuncExpr> {
    let call = node as *mut pg_sys::FuncExpr;
    (is_node(node, NodeTag::T_FuncExpr) && function_is((*call).funcid, &["enforce"]))
        .then_some(call)
}

/// Why a casbin.enforce() call is left to run as a function call.
#[derive(Debug, thiserror::Error)]
enum NotInlined {
    #[error("the model argument is not a text constant")]
    ModelNotConstant,
    #[error("model \"{0}\" does not exist")]
    ModelNotFound(String),
    #[error("model \"{model}\" expects {expected} request fields, got {got}")]
    RequestFields {
        model: String,
        expected: usize,
        got: usize,
    },
    #[error("the request calls a volatile function")]
    VolatileRequest,
}

/// An inlinable casbin.enforce() call: its model, an expression per request field, and for a
/// request that is neither ARRAY[...] nor a constant array, a guard sending arrays of another
/// shape (or NULL) to the function itself.
struct Inlinable {
    model: Rc<Model>,
    fields: Vec<*mut pg_sys::Node>,
    guard: Option<*mut pg_sys::Node>,
}

/// The target list expressions of `sql`, a SELECT with parameters of `types`.
unsafe fn parse_select(sql: &str, types: &[Oid]) -> Vec<*mut pg_sys::Node> {
    let sql = CString::new(sql).expect("no NUL in SQL");
    let sql = pg_sys::pstrdup(sql.as_ptr());
    let raw = PgList::<pg_sys::RawStmt>::from_pg(pg_sys::pg_parse_query(sql))
        .get_ptr(0)
        .expect("one statement");
    let q = pg_sys::parse_analyze_fixedparams(
        raw,
        sql,
        types.as_ptr(),
        types.len() as c_int,
        null_mut(),
    );
    PgList::<pg_sys::TargetEntry>::from_pg((*q).targetList)
        .iter_ptr()
        .map(|entry| (*entry).expr.cast())
        .collect()
}

unsafe fn inlinable(call: *mut pg_sys::FuncExpr) -> Result<Inlinable, NotInlined> {
    let args = PgList::<pg_sys::Node>::from_pg((*call).args);
    let name = args
        .get_ptr(1)
        .and_then(|node| text_const(node))
        .ok_or(NotInlined::ModelNotConstant)?;
    let model = Model::cached(&name).ok_or_else(|| NotInlined::ModelNotFound(name.clone()))?;
    let arity = model.request.len();
    let request = args.get_ptr(0).expect("enforce takes a request");
    let is_const = is_node(request, NodeTag::T_Const);
    let (fields, guard): (Vec<*mut pg_sys::Node>, _) = if is_node(request, NodeTag::T_ArrayExpr)
        && !(*(request as *mut pg_sys::ArrayExpr)).multidims
    {
        let elements =
            PgList::<pg_sys::Node>::from_pg((*(request as *mut pg_sys::ArrayExpr)).elements);
        (elements.iter_ptr().collect(), None)
    } else if is_const && !(*(request as *mut pg_sys::Const)).constisnull {
        let values =
            Vec::<Option<String>>::from_datum((*(request as *mut pg_sys::Const)).constvalue, false)
                .expect("a text[] constant");
        let fields = values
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
            .collect();
        (fields, None)
    } else {
        // Any other text[] expression E: its n elements, from whatever lower bound. The guard
        // passes other shapes and NULL to casbin.enforce(E) itself, which raises their error or
        // returns false; cheaper conditions may already deny such a request first.
        if pg_sys::contain_volatile_functions(request) {
            return Err(NotInlined::VolatileRequest);
        }
        let fields = (0..arity)
            .map(|k| format!("$1[pg_catalog.array_lower($1, 1) OPERATOR(pg_catalog.+) {k}]"))
            .collect::<Vec<_>>()
            .join(", ");
        let model_name = model.name.quoted();
        let sql = format!(
            "SELECT {fields}, CASE
                WHEN pg_catalog.array_ndims($1) OPERATOR(pg_catalog.=) 1
                AND pg_catalog.cardinality($1) OPERATOR(pg_catalog.=) {arity}
                THEN true
                ELSE casbin.enforce($1, {model_name})
            END"
        );
        let mut sub = Substitution {
            elems: &[request],
            depth: 0,
        };
        let sub = &mut sub as *mut Substitution as *mut c_void;
        let mut exprs: Vec<*mut pg_sys::Node> = parse_select(&sql, &[pg_sys::TEXTARRAYOID])
            .into_iter()
            .map(|e| substitute(e, sub))
            .collect();
        let guard = exprs.pop();
        (exprs, guard)
    };
    if fields.len() != arity {
        return Err(NotInlined::RequestFields {
            model: name,
            expected: arity,
            got: fields.len(),
        });
    }
    if fields
        .iter()
        .any(|e| pg_sys::contain_volatile_functions(*e))
    {
        return Err(NotInlined::VolatileRequest);
    }
    Ok(Inlinable {
        model,
        fields,
        guard,
    })
}

/// Replaces casbin.enforce(request, 'model') by the model's decision expression, so the planner
/// can join it with the rest of the query. A call that cannot be inlined is left as is and runs as
/// a function call per row, with a NOTICE saying why.
pub(crate) unsafe fn rewrite_enforce(call: *mut pg_sys::FuncExpr) -> Option<*mut pg_sys::Node> {
    let Inlinable {
        model,
        fields,
        guard,
    } = inlinable(call)
        .inspect_err(|reason| {
            // The fallback reports a missing model or wrong request as an error itself.
            if !matches!(
                reason,
                NotInlined::ModelNotFound(_) | NotInlined::RequestFields { .. }
            ) {
                notice!("casbin.enforce() is not inlined, so it runs per row: {reason}");
            }
        })
        .ok()?;
    let types = vec![pg_sys::TEXTOID; fields.len()];
    let expr = parse_select(&model.check_sql(), &types)[0];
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
    let (_, mut owner) = crate::model::model_relid_and_owner();
    check_as_owner(expr, &mut owner as *mut Oid as *mut c_void);
    let mut sub = Substitution {
        elems: &fields,
        depth: 0,
    };
    let expr = substitute(expr, &mut sub as *mut Substitution as *mut c_void);
    // enforce() is false, never NULL, when a request field is NULL.
    let mut conds = PgList::<pg_sys::Node>::new();
    if let Some(guard) = guard {
        conds.push(guard);
    }
    for e in &fields {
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
/// Usually the planner hook inlines the model's decision expression in place of this call (see
/// `rewrite_enforce`), so the planner can join it with the rest of the query. This function is
/// the fallback for calls it cannot inline, e.g. with a non-constant model; it runs per row.
///   where casbin.enforce(array[$sub, ds.id, 'read'])
///   where casbin.enforce(array[$sub, $dom, ds.id, 'read'], 'docs')
#[pg_extern(stable, parallel_safe, cost = 1000)]
fn enforce(request: Option<Array<&str>>, model: default!(Option<&str>, "'default'")) -> bool {
    let (Some(request), Some(model)) = (request, model) else {
        return false;
    };
    let array = request.into_array_type();
    // SAFETY: `array` is the detoasted argument, valid for this call.
    let (ndim, values) = unsafe {
        (
            (*array).ndim,
            Vec::<Option<String>>::from_datum(pg_sys::Datum::from(array), false),
        )
    };
    (ndim <= 1)
        .ok_or(Error::MultidimensionalRequest)
        .or_pg_error();
    let Some(Some(values)) = values.map(|values| values.into_iter().collect::<Option<Vec<_>>>())
    else {
        return false;
    };
    let vals: Vec<&str> = values.iter().map(String::as_str).collect();
    crate::pg::privileged(|| {
        let m = Model::cached(model)
            .ok_or_else(|| Error::ModelNotFound(model.to_owned()))
            .or_pg_error();
        (vals.len() == m.request.len())
            .ok_or_else(|| Error::RequestFields {
                model: model.to_owned(),
                expected: m.request.len(),
                got: vals.len(),
            })
            .or_pg_error();
        m.enforce(&vals)
    })
}
