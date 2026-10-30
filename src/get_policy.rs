//! Replaces `casbin.get_policy`/`casbin.get_role` in FROM by a subquery over the rule table, and
//! their `->> 'field'` / `@> '{...}'` filters by conditions on its columns.

use crate::Error;
use crate::hook::{Target, function_is};
use crate::model::Model;
use crate::pg::{OrPgError, Quote, is_node, text_const};
use pgrx::pg_sys::{self, NodeTag, Oid};
use pgrx::{FromDatum, IntoDatum, JsonB, PgList};
use std::ffi::CString;
use std::ptr::null_mut;

/// The single function call of a function RTE, if it is casbin.get_policy or casbin.get_role.
pub(crate) unsafe fn policy_call(rte: *mut pg_sys::RangeTblEntry) -> Option<*mut pg_sys::FuncExpr> {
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

/// Replaces our function RTE by a subquery; returns the rule's field names.
pub(crate) unsafe fn replace_rte(rte: *mut pg_sys::RangeTblEntry) -> Option<Vec<String>> {
    let call = policy_call(rte)?;
    let args = PgList::<pg_sys::Node>::from_pg((*call).args);
    let ptype = text_const(args.get_ptr(0)?)?;
    let model = text_const(args.get_ptr(1)?)?;
    let fields = Model::cached(&model)?.field_names(&ptype)?;
    let cols: Vec<String> = (0..fields.len()).map(|i| format!("v{i}")).collect();
    let keys: Vec<String> = fields.iter().map(|f| f.quoted()).collect();
    let sql = format!(
        "select pg_catalog.jsonb_object(array[{keys}]::text[], array[{cols}]::text[]), {cols} \
         from casbin.rule where model operator(pg_catalog.=) {m} and ptype operator(pg_catalog.=) {pt} \
         order by id",
        keys = keys.join(", "),
        cols = cols.join(", "),
        m = model.quoted(),
        pt = ptype.quoted(),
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
        names.push(
            pg_sys::makeString(pg_sys::pstrdup(CString::new(c.as_str()).unwrap().as_ptr())).cast(),
        );
    }
    (*(*rte).eref).colnames = names.into_pg();
    Some(fields)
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

pub(crate) unsafe fn rewrite_op(
    op: *mut pg_sys::OpExpr,
    targets: &[Target],
) -> Option<*mut pg_sys::Node> {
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
        let i = t
            .fields
            .iter()
            .position(|f| *f == key)
            .ok_or_else(|| Error::UnknownRuleField {
                key: key.clone(),
                fields: t.fields.clone(),
            })
            .or_pg_error();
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
