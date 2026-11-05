//! Planner hook to rewrite pgcasbin functions into plain SQL that the planner can optimize.
//!
//! Current rewrite passes:
//! - `pgcasbin.enforce(request, model, context, r, p, e, m)`
//! - `pgcasbin.get_policy`/`pgcasbin.get_role`

use crate::EXTSCHEMA;
use crate::Error;
use crate::model::{Context, Model, key};
use crate::pg::{OkOrPgError, Quote, UnwrapOrPgError, is_node, text_const};
use itertools::Itertools;
use pgrx::pg_sys::{self, NodeTag, Oid};
use pgrx::prelude::*;
use pgrx::{FromDatum, GucContext, GucFlags, GucRegistry, GucSetting, IntoDatum, JsonB, PgList};
use std::cell::Cell;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr::null_mut;
use std::rc::Rc;

static mut PREV_PLANNER_HOOK: pg_sys::planner_hook_type = None;

/// `pgcasbin.candidate_limit`: the most values of a per-row request field that an inlined check
/// lists for the planner to start from.
static CANDIDATE_LIMIT: GucSetting<i32> = GucSetting::<i32>::new(1000);

/// `pgcasbin.candidate_form`: how an inlined check lists the values of a per-row request field.
#[derive(Clone, Copy, PartialEq, pgrx::PostgresGucEnum)]
enum CandidateForm {
    /// `field = any(array(<values>))`, which index scans and pg_search take as a key filter;
    /// the planner assumes 10 values.
    #[name = c"array"]
    Array,
    /// `field in (select from pgcasbin.candidates(...))`, whose row count the planner knows.
    #[name = c"srf"]
    Srf,
}

static CANDIDATE_FORM: GucSetting<CandidateForm> =
    GucSetting::<CandidateForm>::new(CandidateForm::Array);

pub fn register_gucs() {
    GucRegistry::define_int_guc(
        c"pgcasbin.candidate_limit",
        c"Values of a per-row request field that an inlined enforce lists, at most.",
        c"When one request field varies per row and the others are known when planning, and at most this many values of it can be allowed, enforce is inlined with a condition that the field is one of them, so the planner can start from the rows they match. 0 disables it.",
        &CANDIDATE_LIMIT,
        0,
        i32::MAX,
        GucContext::Userset,
        GucFlags::default(),
    );
    GucRegistry::define_enum_guc(
        c"pgcasbin.candidate_form",
        c"How an inlined enforce lists the values of a per-row request field: array or srf.",
        c"array compares the field with an array, which index scans and pg_search use as a key filter, but whose length the planner guesses as 10. srf joins pgcasbin.candidates(), whose row count the planner knows.",
        &CANDIDATE_FORM,
        GucContext::Userset,
        GucFlags::default(),
    );
}

thread_local! {
    /// The parameters bound for the plan being made, if any.
    static BOUND_PARAMS: Cell<pg_sys::ParamListInfo> = const { Cell::new(null_mut()) };
}

pub fn register_planner_hook() {
    unsafe {
        PREV_PLANNER_HOOK = pg_sys::planner_hook;
        pg_sys::planner_hook = Some(planner_hook);
    }
}

#[pg_guard]
unsafe extern "C-unwind" fn planner_hook(
    parse: *mut pg_sys::Query,
    query_string: *const c_char,
    cursor_options: c_int,
    bound_params: pg_sys::ParamListInfo,
) -> *mut pg_sys::PlannedStmt {
    if should_rewrite(parse.cast(), null_mut()) {
        let outer_params = BOUND_PARAMS.replace(bound_params);
        let rewritten = rewrite_query(parse, &[]);
        BOUND_PARAMS.set(outer_params);
        if rewritten && pg_sys::message_level_is_interesting(pg_sys::DEBUG1 as c_int) {
            let sql = CStr::from_ptr(pg_sys::pg_get_querydef(parse, true));
            debug1!(
                "{EXTSCHEMA} rewrote the query as:\n{}",
                sql.to_string_lossy()
            );
        }
    }
    match PREV_PLANNER_HOOK {
        Some(prev) => prev(parse, query_string, cursor_options, bound_params),
        None => pg_sys::standard_planner(parse, query_string, cursor_options, bound_params),
    }
}

/// The oids of the functions the planner hook rewrites.
#[derive(Clone, Copy, Default)]
struct Functions {
    enforce: Oid,
    get_policy: Oid,
    get_role: Oid,
}

thread_local! {
    /// InvalidOid until looked up, and again once pg_proc changes.
    static FUNCTIONS: Cell<Functions> = Cell::default();
}

unsafe extern "C-unwind" fn on_syscache(_arg: pg_sys::Datum, _cacheid: c_int, _hashvalue: u32) {
    FUNCTIONS.take();
}

/// Forgets the function oids whenever pg_proc changes, e.g. by (re)creating the extension.
pub fn register_syscache_callback() {
    unsafe {
        pg_sys::CacheRegisterSyscacheCallback(
            pg_sys::SysCacheIdentifier::PROCOID as c_int,
            Some(on_syscache),
            pg_sys::Datum::from(0),
        );
    }
}

unsafe fn functions() -> Functions {
    let functions = FUNCTIONS.get();
    if functions.enforce != pg_sys::InvalidOid {
        return functions;
    }
    let lookup = |function: &str, args: &[Oid]| {
        let name = CString::new(format!("{EXTSCHEMA}.{function}")).expect("no NUL in a name");
        let name = pg_sys::stringToQualifiedNameList(name.as_ptr(), null_mut());
        pg_sys::LookupFuncName(name, args.len() as c_int, args.as_ptr(), true)
    };
    let text = pg_sys::TEXTOID;
    let functions = Functions {
        enforce: lookup(
            "enforce",
            &[pg_sys::TEXTARRAYOID, text, text, text, text, text, text],
        ),
        get_policy: lookup("get_policy", &[text, text]),
        get_role: lookup("get_role", &[text, text]),
    };
    FUNCTIONS.set(functions);
    functions
}

/// Whether the query tree contains a call that may be rewritten.
unsafe extern "C-unwind" fn should_rewrite(node: *mut pg_sys::Node, cx: *mut c_void) -> bool {
    node.as_ref().is_some_and(|n| match n.type_ {
        NodeTag::T_FuncExpr if is_enforce(node.cast()) => true,
        // Returning false still walks into the RTE's contents.
        NodeTag::T_RangeTblEntry => list_rte_func(node.cast()).is_some(),
        NodeTag::T_Query => pg_sys::query_tree_walker_impl(
            node.cast(),
            Some(should_rewrite),
            cx,
            pg_sys::QTW_EXAMINE_RTES_BEFORE as c_int,
        ),
        _ => pg_sys::expression_tree_walker_impl(node, Some(should_rewrite), cx),
    })
}

/// A FROM item rewritten by `rewrite_list_rte`: range table index `rti`, `depth` query levels up.
#[derive(Clone)]
struct ListRte {
    depth: u32,
    rti: u32,
    /// Shared with the queries nested in it.
    fields: Rc<[String]>,
}

struct Rewrite {
    list_rtes: Vec<ListRte>,
    /// Set when subqueries were inserted into this query level.
    sublinks: bool,
    /// Set when a call was replaced at this level or in its subqueries.
    rewritten: bool,
}

/// Rewrites query `q`, given the rewritten FROM items of the queries enclosing it; whether it
/// replaced a call.
unsafe fn rewrite_query(q: *mut pg_sys::Query, outer: &[ListRte]) -> bool {
    let rtable = PgList::<pg_sys::RangeTblEntry>::from_pg((*q).rtable);
    let mut list_rtes = rtable
        .iter_ptr()
        .enumerate()
        .filter_map(|(i, rte)| {
            rewrite_list_rte(rte).map(|fields| ListRte {
                depth: 0,
                rti: i as u32 + 1,
                fields: fields.into(),
            })
        })
        .collect::<Vec<_>>();
    let rewritten = !list_rtes.is_empty();

    list_rtes.extend(outer.iter().map(|rte| ListRte {
        depth: rte.depth + 1,
        ..rte.clone()
    }));

    let mut rewrite = Rewrite {
        list_rtes,
        sublinks: false,
        rewritten,
    };
    pg_sys::query_tree_mutator_impl(
        q,
        Some(mutate),
        (&raw mut rewrite).cast(),
        pg_sys::QTW_DONT_COPY_QUERY as c_int,
    );
    if rewrite.sublinks {
        (*q).hasSubLinks = true;
    }
    rewrite.rewritten
}

#[pg_guard]
unsafe extern "C-unwind" fn mutate(node: *mut pg_sys::Node, cx: *mut c_void) -> *mut pg_sys::Node {
    let Some(n) = node.as_ref() else {
        return node;
    };
    let rewrite = &mut *cx.cast::<Rewrite>();
    let new = match n.type_ {
        NodeTag::T_Query => {
            rewrite.rewritten |= rewrite_query(node.cast(), &rewrite.list_rtes);
            Some(node)
        }
        NodeTag::T_FuncExpr if is_enforce(node.cast()) => {
            rewrite_enforce(node.cast()).inspect(|_| {
                rewrite.sublinks = true;
                rewrite.rewritten = true;
            })
        }
        NodeTag::T_OpExpr => rewrite_list_op(node.cast(), &rewrite.list_rtes),
        _ => None,
    };
    new.unwrap_or_else(|| pg_sys::expression_tree_mutator_impl(node, Some(mutate), cx))
}

unsafe fn is_enforce(call: *mut pg_sys::FuncExpr) -> bool {
    (*call).funcid == functions().enforce
}

/// Why a pgcasbin.enforce() call is left to run as a function call.
#[derive(Debug, thiserror::Error)]
enum NotInlined {
    #[error("the model argument is not a text constant")]
    ModelNotConstant,
    #[error("the context arguments are not text constants")]
    ContextNotConstant,
    #[error("model \"{0}\" does not exist")]
    ModelNotFound(String),
    #[error("{0}")]
    Context(Error),
    #[error("model \"{model}\" expects {expected} request fields, got {got}")]
    RequestFields {
        model: String,
        expected: usize,
        got: usize,
    },
    #[error("the request calls a volatile function")]
    VolatileRequest,
}

/// A call's arguments in declaration order, named arguments placed and defaults filled in.
unsafe fn positional_args(call: *mut pg_sys::FuncExpr) -> PgList<pg_sys::Node> {
    let tuple = pg_sys::SearchSysCache1(
        pg_sys::SysCacheIdentifier::PROCOID as c_int,
        pg_sys::Datum::from((*call).funcid),
    );
    assert!(
        !tuple.is_null(),
        "cache lookup failed for function {:?}",
        (*call).funcid
    );
    let args = pg_sys::expand_function_arguments(
        pg_sys::list_copy((*call).args),
        false,
        (*call).funcresulttype,
        tuple,
    );
    pg_sys::ReleaseSysCache(tuple);
    PgList::from_pg(args)
}

/// An inlinable pgcasbin.enforce() call: its model and context, an expression per request field,
/// and for a request that is neither ARRAY[...] nor a constant array, a guard sending arrays of
/// another shape (or NULL) to the function itself.
struct Inlinable {
    model: Rc<Model>,
    ctx: Context,
    fields: Vec<*mut pg_sys::Node>,
    guard: Option<*mut pg_sys::Node>,
}

unsafe fn inlinable(call: *mut pg_sys::FuncExpr) -> Result<Inlinable, NotInlined> {
    let args = positional_args(call);
    let name = args
        .get_ptr(1)
        .and_then(|node| text_const(node))
        .ok_or(NotInlined::ModelNotConstant)?;
    let model = Model::new_from_cached(&name)
        .unwrap_or_pg_error()
        .ok_or_else(|| NotInlined::ModelNotFound(name.clone()))?;
    let context: Vec<String> = (2..7)
        .map(|i| args.get_ptr(i).and_then(|node| text_const(node)))
        .collect::<Option<_>>()
        .ok_or(NotInlined::ContextNotConstant)?;
    let [context, r, p, e, m] = [0, 1, 2, 3, 4].map(|i| context[i].as_str());
    let ctx = model
        .context(context, [r, p, e, m])
        .map_err(NotInlined::Context)?;
    let arity = model.requests[usize::from(ctx.r)].len();
    let request = args.get_ptr(0).expect("enforce takes a request");
    let (fields, guard): (Vec<*mut pg_sys::Node>, _) = if is_node(request, NodeTag::T_ArrayExpr)
        && !(*request.cast::<pg_sys::ArrayExpr>()).multidims
    {
        let elements =
            PgList::<pg_sys::Node>::from_pg((*request.cast::<pg_sys::ArrayExpr>()).elements);
        (elements.iter_ptr().collect(), None)
    } else if is_node(request, NodeTag::T_Const) && !(*request.cast::<pg_sys::Const>()).constisnull
    {
        let values =
            Vec::<Option<String>>::from_datum((*request.cast::<pg_sys::Const>()).constvalue, false)
                .expect("a text[] constant");
        let fields = values
            .iter()
            .map(|v| make_text_const(v.as_deref()))
            .collect();
        (fields, None)
    } else {
        // Any other text[] expression E: its n elements, from whatever lower bound. The guard
        // passes other shapes and NULL to pgcasbin.enforce(E) itself, which raises their error or
        // returns false; cheaper conditions may already deny such a request first.
        if pg_sys::contain_volatile_functions(request) {
            return Err(NotInlined::VolatileRequest);
        }
        let fields = (0..arity)
            .map(|k| format!("$1[pg_catalog.array_lower($1, 1) OPERATOR(pg_catalog.+) {k}]"))
            .collect::<Vec<_>>()
            .join(", ");
        let call_args = [model.name.as_str(), context, r, p, e, m]
            .map(Quote::quoted)
            .join(", ");
        let sql = format!(
            "SELECT {fields}, CASE
                WHEN pg_catalog.array_ndims($1) OPERATOR(pg_catalog.=) 1
                AND pg_catalog.cardinality($1) OPERATOR(pg_catalog.=) {arity}
                THEN true
                ELSE {EXTSCHEMA}.enforce($1, {call_args})
            END"
        );
        let mut substitution = Substitution {
            elems: &[request],
            depth: 0,
        };
        let cx = (&raw mut substitution).cast();
        let mut exprs: Vec<*mut pg_sys::Node> = parse_select(&sql, &[pg_sys::TEXTARRAYOID])
            .into_iter()
            .map(|e| substitute(e, cx))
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
        ctx,
        fields,
        guard,
    })
}

/// Replaces pgcasbin.enforce(request, 'model', ...) by the context's decision expression, so the planner
/// can join it with the rest of the query. A call that cannot be inlined is left as is and runs as
/// a function call per row, with a NOTICE saying why.
unsafe fn rewrite_enforce(call: *mut pg_sys::FuncExpr) -> Option<*mut pg_sys::Node> {
    let Inlinable {
        model,
        ctx,
        fields,
        guard,
    } = inlinable(call)
        .inspect_err(|reason| {
            // The fallback reports a missing model, wrong context or wrong request as an error
            // itself.
            if !matches!(
                reason,
                NotInlined::ModelNotFound(_)
                    | NotInlined::Context(_)
                    | NotInlined::RequestFields { .. }
            ) {
                notice!("{EXTSCHEMA}.enforce() is not inlined, so it runs per row: {reason}");
            }
        })
        .ok()?;
    let types = vec![pg_sys::TEXTOID; fields.len()];
    // Fields reading columns of this query level vary per row.
    let varying = fields
        .iter()
        .enumerate()
        .filter(|&(_, &e)| pg_sys::contain_var_clause(e))
        .fold(0u64, |mask, (i, _)| {
            mask | 1u64.checked_shl(i as u32).unwrap_or(0)
        });
    let sql = model.check(ctx, varying);
    let expr = parse_select(&sql, &types)[0];
    let (_, mut owner) = crate::model::model_relid_and_owner();
    check_as_owner(expr, (&raw mut owner).cast());
    let mut substitution = Substitution {
        elems: &fields,
        depth: 0,
    };
    let expr = substitute(expr, (&raw mut substitution).cast());
    let candidates = candidate_filter(&model, ctx, &fields, varying);
    // enforce() is false, never NULL, when a request field is NULL.
    let not_null = fields
        .iter()
        .filter(|&&e| !is_node(e, NodeTag::T_Const) || (*e.cast::<pg_sys::Const>()).constisnull)
        .map(|&e| {
            let test = pg_sys::palloc0(size_of::<pg_sys::NullTest>()).cast::<pg_sys::NullTest>();
            (*test).xpr.type_ = NodeTag::T_NullTest;
            (*test).arg = pg_sys::copyObjectImpl(e.cast()).cast();
            (*test).nulltesttype = pg_sys::NullTestType::IS_NOT_NULL;
            (*test).location = -1;
            test.cast()
        });
    Some(make_and(
        guard
            .into_iter()
            .chain(not_null)
            .chain(candidates)
            .chain([expr])
            .collect(),
    ))
}

/// When exactly one request field varies per row, the others are known when planning, and at
/// most `pgcasbin.candidate_limit` values of it can be allowed: `field = any(array(<those
/// values>))`, listed from the rules when the query runs, so that it holds whatever rules that
/// sees. The check still decides; this lets the planner start from the few rows it can match
/// instead of checking rows until it finds them.
unsafe fn candidate_filter(
    model: &Model,
    ctx: Context,
    fields: &[*mut pg_sys::Node],
    varying: u64,
) -> Option<*mut pg_sys::Node> {
    let limit = i64::from(CANDIDATE_LIMIT.get());
    if limit == 0 || varying.count_ones() != 1 || !pg_sys::ActiveSnapshotSet() {
        return None;
    }
    let field = varying.trailing_zeros() as usize;
    let sql = model.candidates(ctx, field)?;
    let values = fields
        .iter()
        .enumerate()
        .map(|(i, &e)| {
            if i == field {
                Some(None)
            } else {
                known_text(e).map(Some)
            }
        })
        .collect::<Option<Vec<Option<String>>>>()?;
    let count = crate::pg::privileged(|| {
        Spi::connect(|client| {
            let args: Vec<_> = values.iter().map(|v| v.as_deref().into()).collect();
            client
                .select(
                    &format!(
                        "SELECT count(*) FROM ({sql} LIMIT {}) candidates",
                        limit + 1
                    ),
                    Some(1),
                    &args,
                )?
                .first()
                .get_one::<i64>()
        })
    })
    .unwrap_or_pg_error()
    .unwrap_or_default();
    if count > limit {
        return None;
    }
    // A field cast to text, such as an integer key, is compared in its own type, so that an index
    // or an index-aware scan on it applies; values not of that type cannot match it.
    let target = fields[field];
    let (column, type_oid) = match (*target).type_ {
        NodeTag::T_CoerceViaIO => {
            let arg = (*target.cast::<pg_sys::CoerceViaIO>())
                .arg
                .cast::<pg_sys::Node>();
            (arg, pg_sys::exprType(arg))
        }
        _ => (target, pg_sys::TEXTOID),
    };
    let n = fields.len() + 1;
    let t = CStr::from_ptr(pg_sys::format_type_be(type_oid)).to_string_lossy();
    let filter = match (CANDIDATE_FORM.get(), type_oid == pg_sys::TEXTOID) {
        (CandidateForm::Array, true) => format!("SELECT ${n} = ANY (ARRAY({sql}))"),
        (CandidateForm::Array, false) => format!(
            "SELECT ${n} = ANY (ARRAY(SELECT v::{t} FROM ({sql}) candidates(v) \
             WHERE pg_catalog.pg_input_is_valid(v, {})))",
            t.quoted()
        ),
        (CandidateForm::Srf, _) => {
            let context = [("r", ctx.r), ("p", ctx.p), ("e", ctx.e), ("m", ctx.m)]
                .into_iter()
                .map(|(sec, i)| key(sec, i).quoted())
                .join(", ");
            let request = (1..n)
                .map(|i| {
                    if i == field + 1 {
                        "NULL".to_owned()
                    } else {
                        format!("${i}")
                    }
                })
                .join(", ");
            format!(
                "SELECT ${n} IN (SELECT v::{t} FROM {EXTSCHEMA}.candidates({}, ARRAY['', {context}], \
                 {field}, ARRAY[{request}]::text[], {}, {count}) candidates(v))",
                model.name.quoted(),
                t.quoted()
            )
        }
    };
    let mut types = vec![pg_sys::TEXTOID; fields.len()];
    types.push(type_oid);
    let expr = parse_select(&filter, &types)[0];
    let (_, mut owner) = crate::model::model_relid_and_owner();
    check_as_owner(expr, (&raw mut owner).cast());
    let elems: Vec<_> = fields.iter().copied().chain([column]).collect();
    let mut substitution = Substitution {
        elems: &elems,
        depth: 0,
    };
    Some(substitute(expr, (&raw mut substitution).cast()))
}

/// The value of request field `e` when known at planning: a text constant, or a parameter bound
/// as a constant for this plan.
unsafe fn known_text(e: *mut pg_sys::Node) -> Option<String> {
    let (value, isnull) = match (*e).type_ {
        NodeTag::T_Const => {
            let c = e.cast::<pg_sys::Const>();
            if (*c).consttype != pg_sys::TEXTOID {
                return None;
            }
            ((*c).constvalue, (*c).constisnull)
        }
        NodeTag::T_Param => {
            let p = e.cast::<pg_sys::Param>();
            let params = BOUND_PARAMS.get();
            if (*p).paramkind != pg_sys::ParamKind::PARAM_EXTERN
                || params.is_null()
                || !(1..=(*params).numParams).contains(&(*p).paramid)
            {
                return None;
            }
            let mut workspace = pg_sys::ParamExternData::default();
            let param = match (*params).paramFetch {
                Some(fetch) => fetch(params, (*p).paramid, false, &mut workspace),
                None => (*params).params.as_mut_ptr().add((*p).paramid as usize - 1),
            };
            if param.is_null()
                || (*param).ptype != pg_sys::TEXTOID
                || u32::from((*param).pflags) & pg_sys::PARAM_FLAG_CONST == 0
            {
                return None;
            }
            ((*param).value, (*param).isnull)
        }
        _ => return None,
    };
    String::from_datum(value, isnull)
}

/// Rule tables read by the inserted subqueries are checked as the extension owner, as
/// pgcasbin.enforce() itself reads them.
unsafe extern "C-unwind" fn check_as_owner(node: *mut pg_sys::Node, owner: *mut c_void) -> bool {
    node.as_ref().is_some_and(|n| match n.type_ {
        NodeTag::T_Query => {
            let q = node.cast::<pg_sys::Query>();
            for info in PgList::<pg_sys::RTEPermissionInfo>::from_pg((*q).rteperminfos).iter_ptr() {
                (*info).checkAsUser = *owner.cast::<Oid>();
            }
            pg_sys::query_tree_walker_impl(q, Some(check_as_owner), owner, 0)
        }
        _ => pg_sys::expression_tree_walker_impl(node, Some(check_as_owner), owner),
    })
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
    let Some(n) = node.as_ref() else {
        return node;
    };
    let substitution = &mut *cx.cast::<Substitution>();
    match n.type_ {
        NodeTag::T_Param
            if (*node.cast::<pg_sys::Param>()).paramkind == pg_sys::ParamKind::PARAM_EXTERN =>
        {
            let i = (*node.cast::<pg_sys::Param>()).paramid as usize - 1;
            let e = pg_sys::copyObjectImpl(substitution.elems[i].cast()).cast();
            if substitution.depth > 0 {
                pg_sys::IncrementVarSublevelsUp(e, substitution.depth as c_int, 0);
            }
            e
        }
        NodeTag::T_Query => {
            substitution.depth += 1;
            let q = pg_sys::query_tree_mutator_impl(node.cast(), Some(substitute), cx, 0);
            substitution.depth -= 1;
            q.cast()
        }
        _ => pg_sys::expression_tree_mutator_impl(node, Some(substitute), cx),
    }
}

/// The call of a FROM item that is just pgcasbin.get_policy(...) or pgcasbin.get_role(...).
unsafe fn list_rte_func(rte: *mut pg_sys::RangeTblEntry) -> Option<*mut pg_sys::FuncExpr> {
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
    let call = expr.cast::<pg_sys::FuncExpr>();
    let f = functions();
    [f.get_policy, f.get_role]
        .contains(&(*call).funcid)
        .then_some(call)
}

/// Replaces a pgcasbin.get_policy/pgcasbin.get_role FROM item by a subquery; returns the rule's field
/// names.
unsafe fn rewrite_list_rte(rte: *mut pg_sys::RangeTblEntry) -> Option<Vec<String>> {
    let call = list_rte_func(rte)?;
    let args = positional_args(call);
    let ptype = text_const(args.get_ptr(0)?)?;
    let model = text_const(args.get_ptr(1)?)?;
    let fields = Model::new_from_cached(&model)
        .unwrap_or_pg_error()?
        .field_names(&ptype)?;
    let columns: Vec<String> = (0..fields.len()).map(|i| format!("v{i}")).collect();
    let sql =
        format!(
        "SELECT pg_catalog.jsonb_object(ARRAY[{keys}]::text[], ARRAY[{columns}]::text[]), {columns}
        FROM {EXTSCHEMA}.rule
        WHERE model OPERATOR(pg_catalog.=) {model}
        AND ptype OPERATOR(pg_catalog.=) {ptype}
        ORDER BY id",
        keys = fields.iter().map(|f| f.quoted()).collect::<Vec<_>>().join(", "),
        columns = columns.join(", "),
        model = model.quoted(),
        ptype = ptype.quoted(),
    );
    (*rte).rtekind = pg_sys::RTEKind::RTE_SUBQUERY;
    (*rte).subquery = parse_query(&sql, &[]);
    (*rte).functions = null_mut();
    (*rte).security_barrier = false;
    let mut names = PgList::<pg_sys::Node>::from_pg((*(*rte).eref).colnames);
    for column in &columns {
        let column = CString::new(column.as_str()).expect("no NUL in a column name");
        names.push(pg_sys::makeString(pg_sys::pstrdup(column.as_ptr())).cast());
    }
    (*(*rte).eref).colnames = names.into_pg();
    Some(fields)
}

/// Replaces `p ->> 'field'` and `p @> '{"field": "value", ...}'` on a rewritten FROM item's
/// output `p` by its field columns.
unsafe fn rewrite_list_op(
    op: *mut pg_sys::OpExpr,
    list_rtes: &[ListRte],
) -> Option<*mut pg_sys::Node> {
    let args = PgList::<pg_sys::Node>::from_pg((*op).args);
    if args.len() != 2 || !is_node(args.get_ptr(0)?, NodeTag::T_Var) {
        return None;
    }
    let var = args.get_ptr(0)?.cast::<pg_sys::Var>();
    let rte = list_rtes.iter().find(|rte| {
        (*var).varno as u32 == rte.rti && (*var).varlevelsup == rte.depth && (*var).varattno == 1
    })?;
    let opcode = pg_sys::get_opcode((*op).opno);
    if opcode == Oid::from(pg_sys::F_JSONB_OBJECT_FIELD_TEXT) {
        let key = text_const(args.get_ptr(1)?)?;
        let i = rte
            .fields
            .iter()
            .position(|f| *f == key)
            .ok_or_pg_error(|| Error::UnknownRuleField {
                key: key.clone(),
                fields: rte.fields.to_vec(),
            });
        return Some(field_var(var, i));
    }
    if opcode == Oid::from(pg_sys::F_JSONB_CONTAINS) {
        let c = args.get_ptr(1)?;
        if !is_node(c, NodeTag::T_Const) || (*c.cast::<pg_sys::Const>()).constisnull {
            return None;
        }
        let json = JsonB::from_datum((*c.cast::<pg_sys::Const>()).constvalue, false)?;
        let conds = json
            .0
            .as_object()
            .filter(|o| !o.is_empty())?
            .iter()
            .map(|(k, v)| {
                let i = rte.fields.iter().position(|f| f == k)?;
                Some(
                    pg_sys::make_opclause(
                        Oid::from(pg_sys::TextEqualOperator),
                        pg_sys::BOOLOID,
                        false,
                        field_var(var, i).cast(),
                        make_text_const(Some(v.as_str()?)).cast(),
                        pg_sys::InvalidOid,
                        pg_sys::DEFAULT_COLLATION_OID,
                    )
                    .cast(),
                )
            })
            .collect::<Option<_>>()?;
        return Some(make_and(conds));
    }
    None
}

/// A text Var for field `i` of the rewritten FROM item `var` points at.
unsafe fn field_var(var: *mut pg_sys::Var, i: usize) -> *mut pg_sys::Node {
    let v = pg_sys::copyObjectImpl(var.cast()).cast::<pg_sys::Var>();
    (*v).varattno = (i + 2) as pg_sys::AttrNumber;
    (*v).varattnosyn = (*v).varattno;
    (*v).vartype = pg_sys::TEXTOID;
    (*v).vartypmod = -1;
    (*v).varcollid = pg_sys::DEFAULT_COLLATION_OID;
    v.cast()
}

/// The analyzed `sql`, a single statement with parameters of `types`.
unsafe fn parse_query(sql: &str, types: &[Oid]) -> *mut pg_sys::Query {
    let sql = pg_sys::pstrdup(CString::new(sql).expect("no NUL in SQL").as_ptr());
    let raw = PgList::<pg_sys::RawStmt>::from_pg(pg_sys::pg_parse_query(sql))
        .get_ptr(0)
        .expect("one statement");
    pg_sys::parse_analyze_fixedparams(raw, sql, types.as_ptr(), types.len() as c_int, null_mut())
}

/// The target list expressions of `sql`, a SELECT with parameters of `types`.
unsafe fn parse_select(sql: &str, types: &[Oid]) -> Vec<*mut pg_sys::Node> {
    PgList::<pg_sys::TargetEntry>::from_pg((*parse_query(sql, types)).targetList)
        .iter_ptr()
        .map(|entry| (*entry).expr.cast())
        .collect()
}

/// A text constant; NULL for None.
unsafe fn make_text_const(value: Option<&str>) -> *mut pg_sys::Node {
    let datum = value.and_then(IntoDatum::into_datum);
    pg_sys::makeConst(
        pg_sys::TEXTOID,
        -1,
        pg_sys::DEFAULT_COLLATION_OID,
        -1,
        datum.unwrap_or(pg_sys::Datum::from(0usize)),
        datum.is_none(),
        false,
    )
    .cast()
}

/// The conjunction of `conds`, which is not empty.
unsafe fn make_and(mut conds: Vec<*mut pg_sys::Node>) -> *mut pg_sys::Node {
    if conds.len() == 1 {
        return conds.pop().expect("one condition");
    }
    let mut list = PgList::<pg_sys::Node>::new();
    for cond in conds {
        list.push(cond);
    }
    pg_sys::makeBoolExpr(pg_sys::BoolExprType::AND_EXPR, list.into_pg(), -1).cast()
}
