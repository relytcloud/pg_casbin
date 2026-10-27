//! Planner hook, for calls whose model argument is a constant:
//! * `rbac.enforce(request, model)` is replaced by the model's compiled decision expression with
//!   the request expressions substituted, so the planner can turn it into semi/anti-joins;
//! * a `rbac.get_policy`/`rbac.get_role` call in FROM is replaced by a subquery over the model's
//!   rules that also exposes `v0..vN`, and `p ->> 'field'` and `p @> '{"field": "value"}'` on its
//!   output are rewritten into those columns, so filters reach the rule table's indexes.
//!
//! Anything else keeps the plain functions.

use crate::catalog;
use crate::compile::quote;
use pgrx::pg_sys::{self, NodeTag, Oid};
use pgrx::prelude::*;
use pgrx::{FromDatum, IntoDatum, JsonB, PgList};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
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
struct Target {
    depth: u32,
    rti: u32,
    fields: Vec<String>,
}

unsafe fn is_node(node: *mut pg_sys::Node, tag: NodeTag) -> bool {
    !node.is_null() && (*node).type_ == tag
}

unsafe fn function_is(funcid: Oid, names: &[&str]) -> bool {
    let name = pg_sys::get_func_name(funcid);
    let nsp = pg_sys::get_namespace_name(pg_sys::get_func_namespace(funcid));
    !name.is_null()
        && !nsp.is_null()
        && CStr::from_ptr(nsp).to_bytes() == b"rbac"
        && names.iter().any(|n| CStr::from_ptr(name).to_bytes() == n.as_bytes())
}

unsafe fn enforce_call(node: *mut pg_sys::Node) -> Option<*mut pg_sys::FuncExpr> {
    let call = node as *mut pg_sys::FuncExpr;
    (is_node(node, NodeTag::T_FuncExpr) && function_is((*call).funcid, &["enforce"])).then_some(call)
}

/// The single function call of a function RTE, if it is rbac.get_policy or rbac.get_role.
unsafe fn our_call(rte: *mut pg_sys::RangeTblEntry) -> Option<*mut pg_sys::FuncExpr> {
    if (*rte).rtekind != pg_sys::RTEKind::RTE_FUNCTION || (*rte).funcordinality {
        return None;
    }
    let funcs = PgList::<pg_sys::RangeTblFunction>::from_pg((*rte).functions);
    if funcs.len() != 1 {
        return None;
    }
    let expr = (*funcs.get_ptr(0)?).funcexpr;
    if !is_node(expr, NodeTag::T_FuncExpr) {
        return None;
    }
    let call = expr as *mut pg_sys::FuncExpr;
    function_is((*call).funcid, &["get_policy", "get_role"]).then_some(call)
}

/// Whether the query tree contains a call that may be rewritten.
unsafe extern "C-unwind" fn find(node: *mut pg_sys::Node, cx: *mut c_void) -> bool {
    if node.is_null() {
        return false;
    }
    if is_node(node, NodeTag::T_RangeTblEntry) {
        return our_call(node.cast()).is_some();
    }
    if enforce_call(node).is_some() {
        return true;
    }
    if is_node(node, NodeTag::T_Query) {
        return pg_sys::query_tree_walker_impl(node.cast(), Some(find), cx, pg_sys::QTW_EXAMINE_RTES_BEFORE as c_int);
    }
    pg_sys::expression_tree_walker_impl(node, Some(find), cx)
}

unsafe fn text_const(node: *mut pg_sys::Node) -> Option<String> {
    if !is_node(node, NodeTag::T_Const) {
        return None;
    }
    let c = node as *mut pg_sys::Const;
    if (*c).constisnull || (*c).consttype != pg_sys::TEXTOID {
        return None;
    }
    String::from_datum((*c).constvalue, false)
}

/// Replaces our function RTE by a subquery; returns the rule's field names.
unsafe fn replace_rte(rte: *mut pg_sys::RangeTblEntry) -> Option<Vec<String>> {
    let call = our_call(rte)?;
    let args = PgList::<pg_sys::Node>::from_pg((*call).args);
    let ptype = text_const(args.get_ptr(0)?)?;
    let model = text_const(args.get_ptr(1)?)?;
    let fields = catalog::fields(&model, &ptype)?;
    let cols: Vec<String> = (0..fields.len()).map(|i| format!("v{i}")).collect();
    let keys: Vec<String> = fields.iter().map(|f| quote(f)).collect();
    let sql = format!(
        "select pg_catalog.jsonb_object(array[{keys}]::text[], array[{cols}]::text[]), {cols} \
         from rbac.rule where model operator(pg_catalog.=) {m} and ptype operator(pg_catalog.=) {pt} \
         order by id",
        keys = keys.join(", "),
        cols = cols.join(", "),
        m = quote(&model),
        pt = quote(&ptype),
    );
    let sql = pg_sys::pstrdup(CString::new(sql).expect("no NUL in SQL").as_ptr());
    let raw = PgList::<pg_sys::RawStmt>::from_pg(pg_sys::pg_parse_query(sql)).get_ptr(0)?;
    let sub = pg_sys::parse_analyze_fixedparams(raw, sql, null_mut(), 0, null_mut());

    (*rte).rtekind = pg_sys::RTEKind::RTE_SUBQUERY;
    (*rte).subquery = sub;
    (*rte).functions = null_mut();
    (*rte).security_barrier = false;
    let mut names = PgList::<pg_sys::Node>::from_pg((*(*rte).eref).colnames);
    for c in &cols {
        names.push(pg_sys::makeString(pg_sys::pstrdup(CString::new(c.as_str()).unwrap().as_ptr())).cast());
    }
    (*(*rte).eref).colnames = names.into_pg();
    Some(fields)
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

/// The request expressions of an enforce call: an ARRAY[...] constructor or a constant array.
unsafe fn request_elements(node: *mut pg_sys::Node) -> Option<Vec<*mut pg_sys::Node>> {
    if is_node(node, NodeTag::T_ArrayExpr) {
        let arr = node as *mut pg_sys::ArrayExpr;
        if (*arr).multidims {
            return None;
        }
        return Some(PgList::<pg_sys::Node>::from_pg((*arr).elements).iter_ptr().collect());
    }
    if !is_node(node, NodeTag::T_Const) || (*(node as *mut pg_sys::Const)).constisnull {
        return None;
    }
    let values = Vec::<Option<String>>::from_datum((*(node as *mut pg_sys::Const)).constvalue, false)?;
    Some(
        values
            .into_iter()
            .map(|v| {
                let (datum, null) = match v.and_then(|v| v.into_datum()) {
                    Some(d) => (d, false),
                    None => (pg_sys::Datum::from(0usize), true),
                };
                pg_sys::makeConst(pg_sys::TEXTOID, -1, pg_sys::DEFAULT_COLLATION_OID, -1, datum, null, false).cast()
            })
            .collect(),
    )
}

/// Replaces rbac.enforce(request, 'model') by the model's decision expression.
unsafe fn rewrite_enforce(call: *mut pg_sys::FuncExpr) -> Option<*mut pg_sys::Node> {
    let args = PgList::<pg_sys::Node>::from_pg((*call).args);
    let model = text_const(args.get_ptr(1)?)?;
    let elems = request_elements(args.get_ptr(0)?)?;
    let m = catalog::try_model(&model)?;
    if elems.len() != m.c.request.len() || elems.iter().any(|e| pg_sys::contain_volatile_functions(*e)) {
        return None;
    }
    let sql = CString::new(m.c.templates.check.as_str()).expect("no NUL in SQL");
    let sql = pg_sys::pstrdup(sql.as_ptr());
    let types = vec![pg_sys::TEXTOID; elems.len()];
    let raw = PgList::<pg_sys::RawStmt>::from_pg(pg_sys::pg_parse_query(sql)).get_ptr(0)?;
    let q = pg_sys::parse_analyze_fixedparams(raw, sql, types.as_ptr(), types.len() as c_int, null_mut());
    let expr = (*PgList::<pg_sys::TargetEntry>::from_pg((*q).targetList).get_ptr(0)?).expr as *mut pg_sys::Node;
    let owner = catalog::owner();
    check_as(expr, owner);
    let mut sub = Substitution { elems: &elems, depth: 0 };
    let expr = substitute(expr, &mut sub as *mut Substitution as *mut c_void);
    // enforce() is false, never NULL, when a request field is NULL.
    let mut conds = PgList::<pg_sys::Node>::new();
    for e in &elems {
        if is_node(*e, NodeTag::T_Const) && !(*(*e as *mut pg_sys::Const)).constisnull {
            continue;
        }
        let test = pg_sys::palloc0(std::mem::size_of::<pg_sys::NullTest>()) as *mut pg_sys::NullTest;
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

/// Makes the rule tables read by inserted subqueries be checked as the extension owner, as
/// rbac.enforce() itself reads them.
unsafe fn check_as(node: *mut pg_sys::Node, owner: Oid) {
    unsafe extern "C-unwind" fn walk(node: *mut pg_sys::Node, cx: *mut c_void) -> bool {
        if node.is_null() {
            return false;
        }
        if is_node(node, NodeTag::T_Query) {
            let q = node as *mut pg_sys::Query;
            for info in PgList::<pg_sys::RTEPermissionInfo>::from_pg((*q).rteperminfos).iter_ptr() {
                (*info).checkAsUser = *(cx as *const Oid);
            }
            return pg_sys::query_tree_walker_impl(q, Some(walk), cx, 0);
        }
        pg_sys::expression_tree_walker_impl(node, Some(walk), cx)
    }
    let mut owner = owner;
    walk(node, &mut owner as *mut Oid as *mut c_void);
}

struct Substitution<'a> {
    elems: &'a [*mut pg_sys::Node],
    depth: u32,
}

/// Replaces parameters $1..$n by the request expressions, adjusting their outer references
/// for the subquery level they land in.
#[pg_guard]
unsafe extern "C-unwind" fn substitute(node: *mut pg_sys::Node, cx: *mut c_void) -> *mut pg_sys::Node {
    if node.is_null() {
        return node;
    }
    let sub = &mut *(cx as *mut Substitution);
    if is_node(node, NodeTag::T_Param) {
        let param = node as *mut pg_sys::Param;
        if (*param).paramkind == pg_sys::ParamKind::PARAM_EXTERN {
            let e = pg_sys::copyObjectImpl(sub.elems[(*param).paramid as usize - 1].cast()) as *mut pg_sys::Node;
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

/// A text Var for field `i` of the rewritten FROM item `var` points at.
unsafe fn field_var(var: *mut pg_sys::Var, i: usize) -> *mut pg_sys::Node {
    let v = pg_sys::copyObjectImpl(var.cast()) as *mut pg_sys::Var;
    (*v).varattno = (i + 2) as pg_sys::AttrNumber;
    (*v).varattnosyn = (*v).varattno;
    (*v).vartype = pg_sys::TEXTOID;
    (*v).vartypmod = -1;
    (*v).varcollid = pg_sys::DEFAULT_COLLATION_OID;
    v.cast()
}

unsafe fn rewrite_op(op: *mut pg_sys::OpExpr, targets: &[Target]) -> Option<*mut pg_sys::Node> {
    let args = PgList::<pg_sys::Node>::from_pg((*op).args);
    if args.len() != 2 || !is_node(args.get_ptr(0)?, NodeTag::T_Var) {
        return None;
    }
    let var = args.get_ptr(0)? as *mut pg_sys::Var;
    let t = targets.iter().find(|t| {
        (*var).varno as u32 == t.rti && (*var).varlevelsup == t.depth && (*var).varattno == 1
    })?;
    let opcode = pg_sys::get_opcode((*op).opno);
    if opcode == Oid::from(pg_sys::F_JSONB_OBJECT_FIELD_TEXT) {
        let key = text_const(args.get_ptr(1)?)?;
        let i = t.fields.iter().position(|f| *f == key).unwrap_or_else(|| {
            error!("rule has no field \"{key}\"; its fields are: {}", t.fields.join(", "))
        });
        return Some(field_var(var, i));
    }
    if opcode == Oid::from(pg_sys::F_JSONB_CONTAINS) {
        let c = args.get_ptr(1)?;
        if !is_node(c, NodeTag::T_Const) || (*(c as *mut pg_sys::Const)).constisnull {
            return None;
        }
        let json = JsonB::from_datum((*(c as *mut pg_sys::Const)).constvalue, false)?;
        let obj = json.0.as_object().filter(|o| !o.is_empty())?;
        let mut conds = PgList::<pg_sys::Node>::new();
        for (k, v) in obj {
            let i = t.fields.iter().position(|f| f == k)?;
            let value = pg_sys::makeConst(
                pg_sys::TEXTOID,
                -1,
                pg_sys::DEFAULT_COLLATION_OID,
                -1,
                v.as_str()?.into_datum()?,
                false,
                false,
            );
            conds.push(
                pg_sys::make_opclause(
                    Oid::from(pg_sys::TextEqualOperator),
                    pg_sys::BOOLOID,
                    false,
                    field_var(var, i).cast(),
                    value.cast(),
                    pg_sys::InvalidOid,
                    pg_sys::DEFAULT_COLLATION_OID,
                )
                .cast(),
            );
        }
        return Some(if conds.len() == 1 {
            conds.get_ptr(0)?
        } else {
            pg_sys::makeBoolExpr(pg_sys::BoolExprType::AND_EXPR, conds.into_pg(), -1).cast()
        });
    }
    None
}
