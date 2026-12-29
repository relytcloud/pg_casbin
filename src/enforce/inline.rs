//! Inlining a pgcasbin.enforce() call, as Postgres inlines a SQL function: the decision of its
//! model and context as quals over the request fields, which the planner can join with the rest of
//! the query.

use crate::EXTSCHEMA;
use crate::Error;
use crate::matcher::{AllowList, AllowedQuery, Check, FieldSet, RowFilter};
use crate::model::{Context, Model};
use crate::pg::{Quote, UnwrapOrPgError, any_node, is_node, text_const};
use itertools::Itertools;
use pgrx::pg_sys::{self, NodeTag, Oid};
use pgrx::prelude::*;
use pgrx::{PgBox, PgList};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr::null_mut;
use std::rc::Rc;

/// The arguments of pgcasbin.enforce(), by position.
#[derive(Clone, Copy)]
enum EnforceArg {
    Request = 0,
    Model = 1,
    Context = 2,
    M = 6,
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

/// An inlinable pgcasbin.enforce() call: its model and context, and an expression per request
/// field.
struct Inlinable {
    model: Rc<Model>,
    enforce_context: Context,
    fields: Vec<*mut pg_sys::Node>,
}

unsafe fn inlinable(call: *mut pg_sys::FuncExpr) -> Result<Inlinable, NotInlined> {
    let args = positional_args(call);
    let name = args
        .get_ptr(EnforceArg::Model as usize)
        .and_then(|node| text_const(node))
        .ok_or(NotInlined::ModelNotConstant)?;
    let model = Model::cached(&name)
        .unwrap_or_pg_error()
        .ok_or_else(|| NotInlined::ModelNotFound(name.clone()))?;
    let context: Vec<String> = (EnforceArg::Context as usize..=EnforceArg::M as usize)
        .map(|i| args.get_ptr(i).and_then(|node| text_const(node)))
        .collect::<Option<_>>()
        .ok_or(NotInlined::ContextNotConstant)?;
    let (context, r, p, e, m) = context
        .iter()
        .map(String::as_str)
        .collect_tuple()
        .expect("context, r, p, e and m");
    let enforce_context = model
        .context(context, [r, p, e, m])
        .map_err(NotInlined::Context)?;
    let arity = model.requests[enforce_context.r].len();
    let request = args
        .get_ptr(EnforceArg::Request as usize)
        .expect("enforce takes a request");
    let fields = request_fields(request, arity, || {
        [model.name.as_str(), context, r, p, e, m]
            .map(Quote::quote_literal)
            .join(", ")
    })?;
    if fields.len() != arity {
        return Err(NotInlined::RequestFields {
            model: name,
            expected: arity,
            got: fields.len(),
        });
    }
    if fields
        .iter()
        .any(|field| pg_sys::contain_volatile_functions(*field))
    {
        return Err(NotInlined::VolatileRequest);
    }
    Ok(Inlinable {
        model,
        enforce_context,
        fields,
    })
}

/// An expression per field of `request`, a text[] expression of a model with `arity` request
/// fields. `enforce_args` are the other arguments of pgcasbin.enforce(), as literals.
unsafe fn request_fields(
    request: *mut pg_sys::Node,
    arity: usize,
    enforce_args: impl FnOnce() -> String,
) -> Result<Vec<*mut pg_sys::Node>, NotInlined> {
    if is_node(request, NodeTag::T_ArrayExpr) && !(*request.cast::<pg_sys::ArrayExpr>()).multidims {
        let elements =
            PgList::<pg_sys::Node>::from_pg((*request.cast::<pg_sys::ArrayExpr>()).elements);
        return Ok(elements.iter_ptr().collect());
    }
    // ARRAY[..] of another type cast to text[], as `current_user` makes it one of name: each
    // element, cast.
    if is_node(request, NodeTag::T_ArrayCoerceExpr) {
        let coerce = request.cast::<pg_sys::ArrayCoerceExpr>();
        let array = (*coerce).arg.cast::<pg_sys::ArrayExpr>();
        if is_node(array.cast(), NodeTag::T_ArrayExpr) && !(*array).multidims {
            let fields = PgList::<pg_sys::Node>::from_pg((*array).elements)
                .iter_ptr()
                .map(|element| {
                    let cast = replace_case_test((*coerce).elemexpr.cast(), element.cast());
                    pg_sys::eval_const_expressions(null_mut(), cast)
                })
                .collect();
            return Ok(fields);
        }
    }
    // Any other text[] expression E: its n elements, from whatever lower bound. The first sends
    // other shapes and NULL to pgcasbin.enforce(E) itself, which raises their error or returns
    // false, and is NULL then.
    if pg_sys::contain_volatile_functions(request) {
        return Err(NotInlined::VolatileRequest);
    }
    let element =
        |k: usize| format!("$1[pg_catalog.array_lower($1, 1) OPERATOR(pg_catalog.+) {k}]");
    let sql = format!(
        "SELECT CASE
            WHEN pg_catalog.array_ndims($1) OPERATOR(pg_catalog.=) 1
            AND pg_catalog.cardinality($1) OPERATOR(pg_catalog.=) {arity}
            THEN {first}
            WHEN {EXTSCHEMA}.enforce($1, {enforce_args}) THEN NULL
        END{others}",
        first = element(0),
        others = (1..arity)
            .map(|k| format!(", {element}", element = element(k)))
            .join(""),
        enforce_args = enforce_args()
    );
    let request = [request];
    let mut substitution = Substitution::new(&request);
    let substitution_context = (&raw mut substitution).cast();
    Ok(parse_select(&sql, &[pg_sys::TEXTARRAYOID])
        .into_iter()
        .map(|expr| substitute(expr, substitution_context))
        .collect())
}

/// `node`, the cast of an array's element, with `context`, a `Node`, as that element.
#[pg_guard]
unsafe extern "C-unwind" fn replace_case_test(
    node: *mut pg_sys::Node,
    context: *mut c_void,
) -> *mut pg_sys::Node {
    if is_node(node, NodeTag::T_CaseTestExpr) {
        return pg_sys::copyObjectImpl(context).cast();
    }
    pg_sys::expression_tree_mutator_impl(node, Some(replace_case_test), context)
}

/// Which rows of its query a call is decided for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Site {
    /// Those of its FROM and WHERE: the call is in the WHERE, the target list or the like.
    JoinedRows,
    /// Those of the tables it reads: the call is in a join condition or a security qual.
    TableRows,
}

/// The expression that pgcasbin.enforce(request, 'model', ...) inlines as, deciding the same.
/// A call that cannot be inlined is left to run as a function call per row. `query` is the
/// call's query as written, `site` where the call is in it, `filters_rows` whether NULL would
/// do for false there, and `ordinal` its place among the calls of `query` inlined.
///
/// The request fields that read columns of `query` are the call's key. The call is the
/// dependent join of the query's rows with the decision of their key, which unnests (Neumann,
/// "Unnesting Arbitrary Queries") into a semi-join with the keys allowed among those of the
/// rows, the key domain:
///
/// ```sql
/// key IS NOT NULL AND key IN (
///   WITH keys AS (SELECT DISTINCT key FROM <key domain>),
///   <allowed query>)
/// ```
///
/// An allowed query that takes the keys from the rules reads no key domain: the join with the
/// rows binds them. Its key then includes the fields that read columns of the
/// `enclosing_reads` nearest enclosing queries, which all only read.
///
/// A key field read from the rules that is a one-to-one function of an operand, as `id::text`
/// is of `id`, joins the allowed keys by the operand, which an index may give (see `inverse`):
///
/// ```sql
/// id IN (SELECT <id written as allowed.key> FROM (<allowed query>) allowed)
/// ```
///
/// Under deny-override the rules give the keys denied, none of them NULL, and the rows are
/// filtered by them, hashed once:
///
/// ```sql
/// key IS NOT NULL AND NOT (key IN (<denied query>))
/// ```
///
/// With `allowed_from_items`, the query's rows may repeat and the call is a qual of its WHERE.
/// A key read from the rules that an enclosing query takes part in then joins the rows as a
/// FROM item, pushed to `allowed_from_items`, as IN cannot become a join once the planner pulls
/// the query up:
///
/// ```sql
/// FROM .., (<allowed query>) allowed WHERE key = allowed.key
/// ```
///
/// With `rule_filters`, the call is one of `row_filtered_calls`, and filters the rows by what
/// the rules match (see `filter_rows_by_rules`).
#[expect(clippy::too_many_arguments)]
pub(super) unsafe fn check(
    call: *mut pg_sys::FuncExpr,
    query: *mut pg_sys::Query,
    site: Site,
    filters_rows: bool,
    enclosing_reads: usize,
    allowed_from_items: Option<&mut Vec<*mut pg_sys::RangeTblEntry>>,
    rule_filters: Option<&mut RuleFilters>,
    ordinal: usize,
) -> Option<*mut pg_sys::Node> {
    // A call reading no column decides once per statement, which the function does with the plan
    // it keeps.
    if !reads_column(call.cast()) && !pg_sys::contain_volatile_functions(call.cast()) {
        // Without FROM the call runs once as it is, and the statement stays an expression, as
        // PL/pgSQL takes it to be.
        if (*query).rtable.is_null() {
            return None;
        }
        return Some(inline_expr(
            "SELECT (SELECT $1)",
            &[pg_sys::BOOLOID],
            &[call.cast()],
        ));
    }
    let Inlinable {
        model,
        enforce_context,
        fields,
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
    if !reads_only(query) {
        return None;
    }
    let (keys, allowed_query) =
        keyed_allowed_query(&model, enforce_context, &fields, enclosing_reads, ordinal)?;
    let key_fields = keys.iter().map(|i| fields[i]).collect_vec();
    let key_list = |key: &dyn Fn(usize) -> String| keys.iter().map(key).join(", ");
    let reads_enclosing = |&field: &*mut pg_sys::Node| {
        (1..=enclosing_reads).any(|level| pg_sys::contain_vars_of_level(field, level as c_int))
    };
    let selects_denied = allowed_query.selects_denied;
    let key_name = |i: usize| model.key_name(allowed_query.r, i);
    let key_column = |i: usize| key_name(i).quote_ident();
    let mut rule_filters = rule_filters.zip(allowed_query.row_filter.as_ref());
    let allowed: *mut pg_sys::Node = if let Some((rule_filters, row_filter)) = &mut rule_filters {
        let key_domain = match row_filter.row_keys_cte_name {
            Some(_) => Some(key_domain(query, &key_fields, site, enclosing_reads)?),
            None => None,
        };
        filter_rows_by_rules(
            query,
            row_filter,
            key_name,
            key_domain,
            keys,
            &fields,
            rule_filters,
        )
    } else if allowed_query.reads_keys {
        allowed_among_key_domain(
            &allowed_query,
            key_name,
            key_domain(query, &key_fields, site, enclosing_reads)?,
            keys,
            &fields,
            filters_rows,
        )
        .cast()
    } else {
        if key_fields
            .iter()
            .any(|&field| pg_sys::expression_returns_set(field))
        {
            return None;
        }
        // The rule columns are of the default collation, as the indexes on them are. Equal by
        // bytes under it, a key is equal where its operand is.
        let equal_by_bytes = pg_sys::get_collation_isdeterministic(pg_sys::DEFAULT_COLLATION_OID);
        let inverses = fields
            .iter()
            .enumerate()
            .map(|(i, &field)| {
                (equal_by_bytes && keys.contains(i))
                    .then(|| inverse(field, i, &key_column(i)))
                    .flatten()
            })
            .collect_vec();
        let join_fields = fields
            .iter()
            .zip(&inverses)
            .map(|(&field, inverse)| inverse.as_ref().map_or(field, |inverse| inverse.operand))
            .collect_vec();
        let types = join_fields
            .iter()
            .map(|&field| pg_sys::exprType(field))
            .collect_vec();
        let key_param = |i: usize| {
            format!(
                "${param}{collation}",
                param = i + 1,
                collation = match &inverses[i] {
                    Some(inverse) => equality_collation(inverse.operand),
                    None => " collate \"default\"".to_owned(),
                }
            )
        };
        let steps = |i: usize| inverses[i].iter().flat_map(|inverse| &inverse.steps);
        let depth = keys.iter().map(|i| steps(i).count()).max().unwrap_or(0);
        let allowed_query = (0..depth).fold(allowed_query.sql.to_string(), |allowed_query, n| {
            format!(
                "select {columns} from ({allowed_query}) allowed",
                columns = key_list(&|i| match steps(i).nth(n) {
                    Some(step) => step.clone(),
                    None => format!("allowed.{key}", key = key_column(i)),
                }),
            )
        });
        // A NULL among the allowed keys would make IN NULL for the keys that are not.
        let allowed_query = if depth == 0 || filters_rows && !selects_denied {
            allowed_query
        } else {
            format!(
                "select {columns} from ({allowed_query}) allowed where {not_null}",
                columns = key_list(&|i| format!("allowed.{key}", key = key_column(i))),
                not_null = keys
                    .iter()
                    .filter(|&i| inverses[i].is_some())
                    .map(|i| format!("allowed.{key} is not null", key = key_column(i)))
                    .join(" and "),
            )
        };
        if let Some(from_items) =
            allowed_from_items.filter(|_| !selects_denied && key_fields.iter().any(reads_enclosing))
        {
            let varno = pg_sys::list_length((*query).rtable) + from_items.len() as c_int + 1;
            let allowed_join_query = format!(
                "select from ({allowed_query}) allowed where {key_quals}",
                key_quals = keys
                    .iter()
                    .map(|i| format!(
                        "{key_param} = allowed.{key}",
                        key_param = key_param(i),
                        key = key_column(i)
                    ))
                    .join(" and "),
            );
            let allowed_join = parse_query(&allowed_join_query, &types);
            let from_item = PgList::<pg_sys::RangeTblEntry>::from_pg((*allowed_join).rtable)
                .get_ptr(0)
                .expect("the allowed keys");
            (*from_item).subquery = inline_node((*from_item).subquery.cast(), &join_fields).cast();
            from_items.push(from_item);
            let key_quals = (*(*allowed_join).jointree).quals;
            pg_sys::ChangeVarNodes(key_quals, 1, varno, 0);
            inline_node(key_quals, &join_fields)
        } else {
            let allowed_sublink_query = format!(
                "select {not}(({key_params}) in ({allowed_query}))",
                not = if selects_denied { "not " } else { "" },
                key_params = key_list(&key_param),
            );
            inline_expr(&allowed_sublink_query, &types, &join_fields)
        }
    };

    // enforce() is false when a request field is NULL, where IN is NULL for a key field, and
    // NOT IN is true if no key is denied.
    let not_null = fields
        .iter()
        .enumerate()
        .filter(|&(i, _)| {
            selects_denied || rule_filters.is_some() || !(filters_rows && keys.contains(i))
        })
        .map(|(_, &e)| e)
        .filter(|&e| !is_node(e, NodeTag::T_Const) || (*e.cast::<pg_sys::Const>()).constisnull)
        .map(|e| {
            let mut test = PgBox::<pg_sys::NullTest>::alloc_node(NodeTag::T_NullTest);
            test.arg = pg_sys::copyObjectImpl(e.cast()).cast();
            test.nulltesttype = pg_sys::NullTestType::IS_NOT_NULL;
            test.location = -1;
            test.into_pg().cast()
        });
    let check = make_and(not_null.chain([allowed]));
    // The rows are filtered by the tests and the keys denied, or what the rules match, as one
    // qual.
    Some(match rule_filters {
        Some((rule_filters, _)) => {
            let check = false_if_null(check);
            rule_filters.filters.push(check);
            check
        }
        None if selects_denied => false_if_null(check),
        None => check,
    })
}

/// What the checks that filter the rows of one query by what the rules match add to it.
#[derive(Default)]
pub(super) struct RuleFilters {
    /// The checks.
    filters: Vec<*mut pg_sys::Node>,
    /// The CTEs they read.
    ctes: Vec<*mut pg_sys::CommonTableExpr>,
    /// A test per check that some rule allows.
    any_rule_allows: Vec<*mut pg_sys::Node>,
    /// The few keys that the first check with such allows.
    few_keys: Option<FewKeys>,
}

/// The most keys whose rows a top-k fetches, where it would otherwise filter those of a scan.
const FEW_KEYS: usize = 10_000;

/// The rows that a top-k reads in its order before it fetches those of few keys instead.
const FIRST_ROWS: i64 = 1000;

/// The keys a check allows, where its rules name at most `FEW_KEYS` and match no other.
pub(super) struct FewKeys {
    /// Whether they are that few: a condition reading no row.
    are_few: *mut pg_sys::Node,
    /// Whether a row has one of them: a lookup in an index of its key column.
    is_listed: *mut pg_sys::Node,
    /// The test of the query that some row passes its checks, which reads its rows.
    any_row_passes: Option<*mut pg_sys::Node>,
    /// The checks of the query that filter its rows by what the rules match.
    filters: Vec<*mut pg_sys::Node>,
}

/// The key of a call with request `fields`, and the allowed query of its check at place
/// `ordinal`: the fields that read columns of the query or of its `enclosing_reads` nearest
/// enclosing queries where the rules give such keys, and else those that read its own. None
/// where neither does.
unsafe fn keyed_allowed_query(
    model: &Model,
    enforce_context: Context,
    fields: &[*mut pg_sys::Node],
    enclosing_reads: usize,
    ordinal: usize,
) -> Option<(FieldSet, AllowedQuery)> {
    let fields_of_levels = |levels: usize| -> FieldSet {
        fields
            .iter()
            .positions(|&field| {
                (0..=levels).any(|level| pg_sys::contain_vars_of_level(field, level as c_int))
            })
            .collect()
    };
    // Keys read from the rules need not be the query's own: those of the enclosing queries
    // join them too, where a key domain holds the query's rows only.
    let row_keys = fields_of_levels(0);
    let nonempty = fields
        .iter()
        .positions(|&field| text_const(field).is_some_and(|text| !text.is_empty()))
        .collect();
    [fields_of_levels(enclosing_reads), row_keys]
        .into_iter()
        .filter(|keys| !keys.is_empty())
        .map(|keys| {
            let check = Check {
                keys,
                nonempty,
                ordinal,
            };
            (keys, model.allowed_query(enforce_context, check))
        })
        .find_or_last(|(_, allowed_query)| !allowed_query.reads_keys)
        .filter(|(keys, allowed_query)| !allowed_query.reads_keys || *keys == row_keys)
}

/// The calls among `where_calls`, the calls that are conjuncts of the WHERE of `query`, that
/// filter its rows by what the rules match: all that read columns, where `query` is a top-k that
/// a scan may return in order and each has such a filter. One deciding the keys of a key domain
/// would have that of every row to decide before the first row is returned.
pub(super) unsafe fn row_filtered_calls(
    query: *mut pg_sys::Query,
    where_calls: &[*mut pg_sys::Node],
    enclosing_reads: usize,
) -> Vec<*mut pg_sys::Node> {
    let calls = where_calls
        .iter()
        .copied()
        .filter(|&call| reads_column(call))
        .collect_vec();
    let has_row_filter = |&call: &*mut pg_sys::Node| {
        let Ok(Inlinable {
            model,
            enforce_context,
            fields,
        }) = inlinable(call.cast())
        else {
            return false;
        };
        // Its CTEs are those of `query`, read once for all rows of an enclosing query.
        let mut depth = 1u32;
        !fields
            .iter()
            .any(|&field| reads_enclosing_query(field, (&raw mut depth).cast()))
            && keyed_allowed_query(&model, enforce_context, &fields, enclosing_reads, 0)
                .is_some_and(|(_, allowed_query)| {
                    allowed_query.reads_keys && allowed_query.row_filter.is_some()
                })
    };
    let names_enforce_cte = PgList::<pg_sys::CommonTableExpr>::from_pg((*query).cteList)
        .iter_ptr()
        .any(|cte| {
            CStr::from_ptr((*cte).ctename)
                .to_bytes()
                .starts_with(b"enforce")
        });
    if calls.is_empty()
        || names_enforce_cte
        || !is_top_k(query)
        || !may_scan_in_order(query)
        || !calls.iter().all(has_row_filter)
    {
        return vec![];
    }
    calls
}

/// For the `keys` among request `fields`, the condition of `row_filter` on them, whose CTEs
/// are pushed to `rule_filters` for the query of the call to hold:
///
/// ```sql
/// WITH enforce<n>_row_keys AS NOT MATERIALIZED (SELECT key FROM <key_domain>),
///      <the rules of the check, the lists of what they match, the keys denied>
/// .. WHERE (key IN (SELECT key FROM <list>) OR key ^@ ANY (ARRAY(SELECT prefix FROM <list>)))
///      AND NOT (key IN (SELECT key FROM <the keys denied>))
/// ```
///
/// The lists are read from the rules and hashed once, so the rows may come in any order and
/// stop at any, each probing them. `key_domain` gives the key of each row where the CTEs read
/// them.
///
/// Where one list names a column that an index of `query` looks rows up by, `rule_filters` also
/// gets the conditions to fetch the rows of its keys instead, if few (see
/// `fetch_rows_of_few_keys`):
///
/// ```sql
/// WITH <list>_few(are_all_allowed) AS (
///   SELECT NOT EXISTS (SELECT FROM <list> OFFSET <FEW_KEYS>)
///     AND NOT EXISTS (SELECT FROM <each other list>))
/// (SELECT are_all_allowed FROM <list>_few)
/// column = ANY (ARRAY(SELECT key FROM <list>))
/// ```
///
/// A list counts the values that are the text of some value of its field's column.
unsafe fn filter_rows_by_rules(
    query: *mut pg_sys::Query,
    row_filter: &RowFilter,
    key_name: impl Fn(usize) -> String,
    key_domain: Option<*mut pg_sys::Query>,
    keys: FieldSet,
    fields: &[*mut pg_sys::Node],
    rule_filters: &mut RuleFilters,
) -> *mut pg_sys::Node {
    let key_list = |key: &dyn Fn(usize) -> String| keys.iter().map(key).join(", ");
    let row_keys_cte = row_filter.row_keys_cte_name.as_ref().map(|name| {
        format!(
            ", {name}({key_columns}) as not materialized \
             (select {key_columns} from (select {placeholders}) key_domain)",
            key_columns = key_list(&|i| key_name(i).quote_ident()),
            placeholders = key_list(&|i| format!(
                "null::text collate \"C\" as {key}",
                key = key_name(i).quote_ident()
            )),
        )
    });
    let equal_by_bytes = pg_sys::get_collation_isdeterministic(pg_sys::DEFAULT_COLLATION_OID);
    // The operand that the one field of a list is the text of, and the query of its values
    // that the list names.
    let listed_operands = |list: &AllowList| {
        let &[i] = &list.fields[..] else {
            return None;
        };
        let key = key_name(i).quote_ident();
        let listed = format!(
            "select allowed.{key} from {cte_name} allowed",
            cte_name = list.cte_name
        );
        let inverse = equal_by_bytes
            .then(|| inverse(fields[i], i, &key))
            .flatten();
        (!list.by_prefix).then(|| match inverse {
            Some(Inverse { operand, steps }) => {
                let operands = steps.iter().fold(listed, |listed, step| {
                    format!("select {step} from ({listed}) allowed")
                });
                let operands = format!(
                    "select allowed.{key} from ({operands}) allowed where allowed.{key} is not null"
                );
                (operand, operands)
            }
            None => (fields[i], listed),
        })
    };
    let few_keys = row_filter
        .allow_lists
        .iter()
        .enumerate()
        .filter(|_| rule_filters.few_keys.is_none())
        .find_map(|(n, list)| {
            let (operand, operands) = listed_operands(list)?;
            let column = pg_sys::strip_implicit_coercions(operand);
            let has_an_index = is_node(column, NodeTag::T_Var) && looks_up_by(query, column.cast());
            let none_other = row_filter
                .allow_lists
                .iter()
                .enumerate()
                .filter(|&(other, _)| other != n)
                .map(|(_, other)| {
                    let listed = listed_operands(other).map_or_else(
                        || format!("select from {cte_name}", cte_name = other.cte_name),
                        |(_, operands)| operands,
                    );
                    format!(" and not exists ({listed})")
                })
                .join("");
            has_an_index.then(|| {
                let few_cte_name = format!("{cte_name}_few", cte_name = list.cte_name);
                let few_cte = format!(
                    ", {few_cte_name}(are_all_allowed) as \
                     (select not exists ({operands} offset {FEW_KEYS}){none_other})"
                );
                let conditions = format!(
                    ", (select are_all_allowed from {few_cte_name}), \
                     ${param}{collation} = any (array({operands}))",
                    param = 2 * fields.len() + 1,
                    collation = equality_collation(operand),
                );
                (operand, few_cte, conditions)
            })
        });
    let filter_query = format!(
        "with {ctes} select {condition}, {any_rule_allows}{few_keys}",
        few_keys = few_keys
            .as_ref()
            .map_or("", |(_, _, conditions)| conditions.as_str()),
        ctes = [
            row_keys_cte.as_deref().unwrap_or_default(),
            &row_filter.ctes,
            few_keys.as_ref().map_or("", |(_, cte, _)| cte.as_str()),
        ]
        .concat()
        .trim_start_matches(", "),
        condition = row_filter.condition,
        any_rule_allows = row_filter.any_rule_allows,
    );
    let operand = few_keys.map(|(operand, ..)| operand);
    let prefixes = fields.iter().map(|&field| {
        let prefix = CString::new(constant_prefix(field)).expect("no NUL in a text");
        pg_sys::makeConst(
            pg_sys::TEXTOID,
            -1,
            pg_sys::DEFAULT_COLLATION_OID,
            -1,
            pg_sys::Datum::from(pg_sys::cstring_to_text(prefix.as_ptr())),
            false,
            false,
        )
        .cast::<pg_sys::Node>()
    });
    let fields = &fields
        .iter()
        .copied()
        .chain(prefixes)
        .chain(operand)
        .collect_vec()[..];
    let types = fields
        .iter()
        .enumerate()
        .map(|(i, &field)| match operand {
            Some(_) if i + 1 == fields.len() => pg_sys::exprType(field),
            _ => pg_sys::TEXTOID,
        })
        .collect_vec();
    let filter_query = parse_query(&filter_query, &types);
    for (n, cte) in PgList::<pg_sys::CommonTableExpr>::from_pg((*filter_query).cteList)
        .iter_ptr()
        .enumerate()
    {
        (*cte).ctequery = inline_node((*cte).ctequery, fields);
        if let Some(key_domain) = key_domain.filter(|_| n == 0) {
            // The key domain is a subquery of a CTE of the query.
            pg_sys::IncrementVarSublevelsUp(key_domain.cast(), 2, 1);
            for (entry, i) in PgList::<pg_sys::TargetEntry>::from_pg((*key_domain).targetList)
                .iter_ptr()
                .zip(keys.iter())
            {
                let name = CString::new(key_name(i)).expect("no NUL in a name");
                (*entry).resname = pg_sys::pstrdup(name.as_ptr());
            }
            (*key_domain_from_item(cte)).subquery = key_domain;
        }
        rule_filters.ctes.push(cte);
    }
    let mut conditions = PgList::<pg_sys::TargetEntry>::from_pg((*filter_query).targetList)
        .iter_ptr()
        .map(|entry| inline_node((*entry).expr.cast(), fields))
        .collect_vec()
        .into_iter();
    let (condition, any_rule_allows) = conditions.next_tuple().expect("the condition and the test");
    rule_filters.any_rule_allows.push(any_rule_allows);
    if let Some((are_few, is_listed)) = conditions.next_tuple() {
        rule_filters.few_keys = Some(FewKeys {
            are_few,
            is_listed,
            any_row_passes: None,
            filters: vec![],
        });
    }
    condition
}

/// Adds to `query`, a top-k, what the checks that filter its rows by what the rules match
/// read, `rule_filters`: their CTEs, and
///
/// ```sql
/// AND <some rule allows, per check>
/// AND EXISTS (SELECT FROM <the rows of the query> WHERE <the checks>)
/// ```
///
/// Where the checks pass no row, a scan in the order of the top-k would read every row to
/// return none. The planner evaluates these tests before it: the last reads the rows in the
/// cheapest order and stops at the first that passes. `as_written` is `query` before any call
/// was replaced.
pub(super) unsafe fn add_rule_filters(
    query: *mut pg_sys::Query,
    as_written: *mut pg_sys::Query,
    rule_filters: RuleFilters,
    enclosing_reads: usize,
) -> Option<FewKeys> {
    if rule_filters.filters.is_empty() {
        return None;
    }
    // A CTE that an earlier one equals is that one: checks of one key read the same keys.
    let mut ctes: Vec<*mut pg_sys::CommonTableExpr> = vec![];
    let mut renamed: Vec<(*mut c_char, *mut pg_sys::CommonTableExpr)> = vec![];
    let rename = |node: *mut pg_sys::Node,
                  renamed: &[(*mut c_char, *mut pg_sys::CommonTableExpr)]| {
        let mut references = CteReferences {
            levels_up: 1,
            visit: &mut |reference: *mut pg_sys::RangeTblEntry| {
                let name = CStr::from_ptr((*reference).ctename);
                if let Some(&(_, equal)) = renamed
                    .iter()
                    .find(|&&(from, _)| CStr::from_ptr(from) == name)
                {
                    (*reference).ctename = pg_sys::pstrdup((*equal).ctename);
                    if (*reference).alias.is_null() {
                        (*(*reference).eref).aliasname = pg_sys::pstrdup((*equal).ctename);
                    }
                    (*equal).cterefcount += 1;
                }
            },
        };
        visit_cte_references(node, (&raw mut references).cast());
    };
    for cte in rule_filters.ctes {
        rename((*cte).ctequery, &renamed);
        let equal = ctes.iter().copied().find(|&listed| {
            (*listed).ctematerialized == (*cte).ctematerialized
                && pg_sys::equal((*listed).ctequery.cast(), (*cte).ctequery.cast())
        });
        match equal {
            Some(listed) => renamed.push(((*cte).ctename, listed)),
            None => ctes.push(cte),
        }
    }
    let few_keys = rule_filters.few_keys;
    for &test in rule_filters
        .filters
        .iter()
        .chain(&rule_filters.any_rule_allows)
        .chain(
            few_keys
                .iter()
                .flat_map(|few| [&few.are_few, &few.is_listed]),
        )
    {
        rename(test, &renamed);
    }
    let any_row_passes = any_row_passes(as_written, &rule_filters.filters, &ctes, enclosing_reads);
    for cte in ctes {
        (*query).cteList = pg_sys::lappend((*query).cteList, cte.cast());
    }
    let quals = &raw mut (*(*query).jointree).quals;
    *quals = make_and(
        conjuncts(*quals, &[])
            .into_iter()
            .chain(rule_filters.any_rule_allows)
            .chain(any_row_passes),
    );
    few_keys.map(|few_keys| FewKeys {
        any_row_passes,
        filters: rule_filters.filters,
        ..few_keys
    })
}

/// Turns `query`, a top-k whose rows a check filters by what its rules match, into
///
/// ```sql
/// WITH <its CTEs>, enforce_first_rows AS MATERIALIZED (
///   SELECT .. FROM (SELECT .. WHERE .. ORDER BY .. LIMIT <FIRST_ROWS>)
///   WHERE <the checks> ORDER BY .. LIMIT k)
/// SELECT * FROM enforce_first_rows WHERE <they are k>
/// UNION ALL
/// (SELECT .. WHERE .. AND <few_keys are few> AND <they are not k> AND column = ANY (<few_keys>)
///  ORDER BY .. LIMIT k)
/// UNION ALL
/// (SELECT .. WHERE .. AND NOT <few_keys are few> AND <they are not k> AND <some row passes>
///  ORDER BY .. LIMIT k)
/// ```
///
/// One of the three returns rows, as a choose-plan operator would have it. A scan in the order
/// of the top-k reads most rows to find those of few keys, unless they are among the first:
/// past `FIRST_ROWS`, an index gives the rows of each key at once. Where the keys are not few,
/// the first rows are often k, and spare the test that some row passes: it may read many.
pub(super) unsafe fn fetch_rows_of_few_keys(query: *mut pg_sys::Query, few_keys: FewKeys) {
    let columns = PgList::<pg_sys::TargetEntry>::from_pg((*query).targetList)
        .iter_ptr()
        .filter(|&entry| !(*entry).resjunk)
        .collect_vec();
    // A UNION has columns of types that a value can be cast to.
    let has_pseudo_type = columns.iter().any(|&column| {
        pg_sys::get_typtype(pg_sys::exprType((*column).expr.cast()))
            == pg_sys::TYPTYPE_PSEUDO as c_char
    });
    // The rows are read up to twice.
    if has_pseudo_type
        || pg_sys::contain_volatile_functions(query.cast())
        || pg_sys::contain_var_clause((*query).limitCount)
        || pg_sys::contain_var_clause((*query).limitOffset)
    {
        return;
    }
    let quals = &raw mut (*(*query).jointree).quals;
    *quals = make_and(
        conjuncts(*quals, &[])
            .into_iter()
            .filter(|&qual| Some(qual) != few_keys.any_row_passes),
    );
    let FirstRows {
        cte: first_rows_cte,
        if_k: first_rows,
        are_not_k,
    } = first_rows(query, &few_keys);
    let branch = |quals: Vec<*mut pg_sys::Node>| {
        let branch = pg_sys::copyObjectImpl(query.cast()).cast::<pg_sys::Query>();
        (*branch).cteList = null_mut();
        (*branch).hasRecursive = false;
        let branch_quals = &raw mut (*(*branch).jointree).quals;
        *branch_quals = make_and(conjuncts(*branch_quals, &[]).into_iter().chain(quals));
        branch
    };
    let not_few = pg_sys::make_notclause(pg_sys::copyObjectImpl(few_keys.are_few.cast()).cast());
    let branches = [
        first_rows,
        branch(vec![few_keys.are_few, are_not_k, few_keys.is_listed]),
        branch(
            [
                not_few.cast(),
                pg_sys::copyObjectImpl(are_not_k.cast()).cast(),
            ]
            .into_iter()
            .chain(few_keys.any_row_passes)
            .collect(),
        ),
    ];
    let union = union_all(&branches);
    for (entry, &column) in PgList::<pg_sys::TargetEntry>::from_pg((*union).targetList)
        .iter_ptr()
        .zip(&columns)
    {
        (*entry).resname = (*column).resname;
        (*entry).resorigtbl = (*column).resorigtbl;
        (*entry).resorigcol = (*column).resorigcol;
    }
    pg_sys::IncrementVarSublevelsUp((*first_rows_cte).ctequery, 1, 1);
    // The CTEs of the query are those of the union, one query above each branch.
    for branch in branches
        .into_iter()
        .chain([(*first_rows_cte).ctequery.cast()])
    {
        let mut references = CteReferences {
            levels_up: 0,
            visit: &mut |reference: *mut pg_sys::RangeTblEntry| (*reference).ctelevelsup += 1,
        };
        visit_cte_references(branch.cast(), (&raw mut references).cast());
    }
    (*union).cteList = pg_sys::lappend((*query).cteList, first_rows_cte.cast());
    (*union).hasRecursive = (*query).hasRecursive;
    (*union).hasRowSecurity = (*query).hasRowSecurity;
    (*union).querySource = (*query).querySource;
    (*union).canSetTag = (*query).canSetTag;
    (*union).queryId = (*query).queryId;
    (*union).stmt_location = (*query).stmt_location;
    (*union).stmt_len = (*query).stmt_len;
    std::ptr::copy_nonoverlapping(union, query, 1);
    let ctes = PgList::<pg_sys::CommonTableExpr>::from_pg((*query).cteList)
        .iter_ptr()
        .collect_vec();
    for &cte in &ctes {
        (*cte).cterefcount = 0;
    }
    let mut references = CteReferences {
        levels_up: 0,
        visit: &mut |reference: *mut pg_sys::RangeTblEntry| {
            let name = CStr::from_ptr((*reference).ctename);
            for &cte in &ctes {
                if CStr::from_ptr((*cte).ctename) == name {
                    (*cte).cterefcount += 1;
                }
            }
        },
    };
    visit_cte_references(query.cast(), (&raw mut references).cast());
}

/// The rows of a top-k that pass its checks among the first in its order.
struct FirstRows {
    /// `enforce_first_rows`, as a CTE of the top-k.
    cte: *mut pg_sys::CommonTableExpr,
    /// `SELECT * FROM enforce_first_rows`, where they are the k of the top-k: its result.
    if_k: *mut pg_sys::Query,
    /// Whether they are fewer: a condition reading no row.
    are_not_k: *mut pg_sys::Node,
}

/// For `query`, a top-k whose WHERE holds the checks of `few_keys`, the first rows of
///
/// ```sql
/// WITH enforce_first_rows AS MATERIALIZED (
///   SELECT .. FROM (SELECT <columns> WHERE .. ORDER BY .. LIMIT <FIRST_ROWS>) first_rows
///   WHERE <the checks> ORDER BY .. LIMIT k)
/// SELECT * FROM enforce_first_rows WHERE int8eq((SELECT count(*) FROM enforce_first_rows), k)
/// ```
///
/// The checks filter the rows that the other conditions leave, read in the order of the top-k
/// up to a constant that the planner sees.
unsafe fn first_rows(query: *mut pg_sys::Query, few_keys: &FewKeys) -> FirstRows {
    let is_filter = conjuncts((*(*query).jointree).quals, &[])
        .into_iter()
        .map(|qual| few_keys.filters.contains(&qual))
        .collect_vec();
    let quals_of = |query: *mut pg_sys::Query, filters: bool| {
        conjuncts((*(*query).jointree).quals, &[])
            .into_iter()
            .zip(&is_filter)
            .filter(move |&(_, &is_filter)| is_filter == filters)
            .map(|(qual, _)| qual)
    };
    let scan = pg_sys::copyObjectImpl(query.cast()).cast::<pg_sys::Query>();
    let top_k = pg_sys::copyObjectImpl(query.cast()).cast::<pg_sys::Query>();
    let filters = make_and(quals_of(top_k, true));

    // The scan returns the expressions it orders by, then the columns that the top-k reads.
    let orderings = PgList::<pg_sys::SortGroupClause>::from_pg((*scan).sortClause)
        .iter_ptr()
        .map(|sort| {
            let ordering = pg_sys::get_sortgroupclause_expr(sort, (*scan).targetList);
            (ordering, (*sort).tleSortGroupRef)
        })
        .collect_vec();
    let is_column = |read: *mut pg_sys::Node, column: *mut pg_sys::Node| {
        let (read, column) = (read.cast::<pg_sys::Var>(), column.cast::<pg_sys::Var>());
        is_node(column.cast(), NodeTag::T_Var)
            && (*read).varno == (*column).varno
            && (*read).varattno == (*column).varattno
    };
    let reads = [(*top_k).targetList.cast::<pg_sys::Node>(), filters]
        .into_iter()
        .flat_map(|node| {
            PgList::<pg_sys::Node>::from_pg(pg_sys::pull_vars_of_level(node, 0))
                .iter_ptr()
                .collect_vec()
        })
        .fold(vec![], |mut reads: Vec<*mut pg_sys::Node>, read| {
            let listed = orderings
                .iter()
                .map(|&(ordering, _)| ordering)
                .chain(reads.iter().copied());
            if !listed.into_iter().any(|column| is_column(read, column)) {
                let column = pg_sys::copyObjectImpl(read.cast()).cast::<pg_sys::Var>();
                (*column).varlevelsup = 0;
                reads.push(column.cast());
            }
            reads
        });
    let scan_columns = orderings
        .into_iter()
        .chain(reads.into_iter().map(|read| (read, 0)))
        .collect_vec();
    let tables = (*scan).rtable;
    let column_name = |column: *mut pg_sys::Node| {
        if !is_node(column, NodeTag::T_Var) {
            return c"ordering".as_ptr().cast_mut();
        }
        let column = column.cast::<pg_sys::Var>();
        let table = PgList::<pg_sys::RangeTblEntry>::from_pg(tables)
            .get_ptr((*column).varno as usize - 1)
            .expect("the range table entry of a column");
        pg_sys::get_rte_attribute_name(table, (*column).varattno)
    };
    (*scan).targetList =
        scan_columns
            .iter()
            .enumerate()
            .fold(null_mut(), |list, (n, &(column, sort_reference))| {
                let entry = pg_sys::makeTargetEntry(
                    pg_sys::copyObjectImpl(column.cast()).cast(),
                    n as pg_sys::AttrNumber + 1,
                    column_name(column),
                    false,
                );
                (*entry).ressortgroupref = sort_reference;
                pg_sys::lappend(list, entry.cast())
            });
    (*(*scan).jointree).quals = make_and(quals_of(scan, false));
    (*scan).limitCount = pg_sys::makeConst(
        pg_sys::INT8OID,
        -1,
        pg_sys::InvalidOid,
        size_of::<i64>() as c_int,
        pg_sys::Datum::from(FIRST_ROWS),
        false,
        true,
    )
    .cast();
    (*scan).limitOffset = null_mut();
    (*scan).limitOption = pg_sys::LimitOption::LIMIT_OPTION_COUNT;
    (*scan).cteList = null_mut();
    (*scan).hasRecursive = false;
    // Its own query is the top-k's, one above it.
    pg_sys::IncrementVarSublevelsUp(scan.cast(), 1, 1);
    let mut references = CteReferences {
        levels_up: 0,
        visit: &mut |reference: *mut pg_sys::RangeTblEntry| (*reference).ctelevelsup += 1,
    };
    visit_cte_references(scan.cast(), (&raw mut references).cast());

    let from_scan = parse_query("select from (select 1) first_rows", &[]);
    let scan_item = PgList::<pg_sys::RangeTblEntry>::from_pg((*from_scan).rtable)
        .get_ptr(0)
        .expect("the FROM item");
    (*scan_item).subquery = scan;
    (*(*scan_item).eref).colnames = scan_columns.iter().fold(null_mut(), |list, &(column, _)| {
        pg_sys::lappend(list, pg_sys::makeString(column_name(column)).cast())
    });
    let scan_columns = scan_columns
        .into_iter()
        .map(|(column, _)| column)
        .collect_vec();
    let mut columns = ScanColumns {
        columns: &scan_columns,
        is_column: &is_column,
        depth: 0,
    };
    (*top_k).targetList =
        read_scan_columns((*top_k).targetList.cast(), (&raw mut columns).cast()).cast();
    (*top_k).rtable = (*from_scan).rtable;
    (*top_k).rteperminfos = null_mut();
    (*top_k).jointree = (*from_scan).jointree;
    (*(*top_k).jointree).quals = read_scan_columns(filters, (&raw mut columns).cast());
    (*top_k).cteList = null_mut();
    (*top_k).hasRecursive = false;

    let limit = [(*query).limitCount];
    let if_k = parse_query(
        &format!(
            "with enforce_first_rows as materialized (select {columns}) \
             select * from enforce_first_rows \
             where int8eq((select count(*) from enforce_first_rows), $1) \
               and int8eq((select count(*) from enforce_first_rows), $1) is not true",
            columns = null_columns(query)
        ),
        &[pg_sys::INT8OID],
    );
    let (are_k, are_not_k) = conjuncts((*(*if_k).jointree).quals, &[])
        .into_iter()
        .map(|qual| inline_node(qual, &limit))
        .collect_tuple()
        .expect("the two tests");
    (*(*if_k).jointree).quals = are_k;
    let cte = PgList::<pg_sys::CommonTableExpr>::from_pg((*if_k).cteList)
        .get_ptr(0)
        .expect("the first rows");
    (*cte).ctequery = top_k.cast();
    (*if_k).cteList = null_mut();
    FirstRows {
        cte,
        if_k,
        are_not_k,
    }
}

/// The columns that a subquery returns, for the query of its FROM to read instead of its tables.
struct ScanColumns<'a> {
    columns: &'a [*mut pg_sys::Node],
    is_column: &'a dyn Fn(*mut pg_sys::Node, *mut pg_sys::Node) -> bool,
    depth: u32,
}

/// Replaces what `context`, a `ScanColumns`, returns by the column of its subquery.
#[pg_guard]
unsafe extern "C-unwind" fn read_scan_columns(
    node: *mut pg_sys::Node,
    context: *mut c_void,
) -> *mut pg_sys::Node {
    if node.is_null() {
        return node;
    }
    let scan = &mut *context.cast::<ScanColumns>();
    let column = match (*node).type_ {
        NodeTag::T_Var if (*node.cast::<pg_sys::Var>()).varlevelsup == scan.depth => scan
            .columns
            .iter()
            .position(|&column| (scan.is_column)(node, column)),
        NodeTag::T_Var | NodeTag::T_TargetEntry | NodeTag::T_List => None,
        NodeTag::T_Query => {
            scan.depth += 1;
            let query =
                pg_sys::query_tree_mutator_impl(node.cast(), Some(read_scan_columns), context, 0);
            scan.depth -= 1;
            return query.cast();
        }
        _ if scan.depth == 0 => scan
            .columns
            .iter()
            .position(|&column| pg_sys::equal(node.cast(), column.cast())),
        _ => None,
    };
    match column {
        Some(n) => pg_sys::makeVar(
            1,
            n as pg_sys::AttrNumber + 1,
            pg_sys::exprType(scan.columns[n]),
            pg_sys::exprTypmod(scan.columns[n]),
            pg_sys::exprCollation(scan.columns[n]),
            scan.depth,
        )
        .cast(),
        None => pg_sys::expression_tree_mutator_impl(node, Some(read_scan_columns), context),
    }
}

/// `EXISTS (SELECT FROM <the rows of the query> WHERE <filters>)`, for the query `as_written`,
/// whose `ctes` the filters read. None if no query can tell its rows.
unsafe fn any_row_passes(
    as_written: *mut pg_sys::Query,
    filters: &[*mut pg_sys::Node],
    ctes: &[*mut pg_sys::CommonTableExpr],
    enclosing_reads: usize,
) -> Option<*mut pg_sys::Node> {
    let rows = key_domain(as_written, &[], Site::JoinedRows, enclosing_reads)?;
    pg_sys::IncrementVarSublevelsUp(rows.cast(), 1, 1);
    let filters = filters.iter().map(|&filter| {
        let filter = pg_sys::copyObjectImpl(filter.cast()).cast::<pg_sys::Node>();
        // The CTEs of the query are one more query up.
        let mut references = CteReferences {
            levels_up: 1,
            visit: &mut |reference: *mut pg_sys::RangeTblEntry| {
                (*reference).ctelevelsup += 1;
                let name = CStr::from_ptr((*reference).ctename);
                for &cte in ctes {
                    if CStr::from_ptr((*cte).ctename) == name {
                        (*cte).cterefcount += 1;
                    }
                }
            },
        };
        visit_cte_references(filter, (&raw mut references).cast());
        filter
    });
    let quals = &raw mut (*(*rows).jointree).quals;
    *quals = make_and(
        conjuncts(*quals, &[])
            .into_iter()
            .filter(|qual| !qual.is_null())
            .chain(filters)
            .collect_vec(),
    );
    (*rows).hasSubLinks = true;
    let mut any_row = PgBox::<pg_sys::SubLink>::alloc_node(NodeTag::T_SubLink);
    any_row.subLinkType = pg_sys::SubLinkType::EXISTS_SUBLINK;
    any_row.subselect = rows.cast();
    any_row.location = -1;
    Some(any_row.into_pg().cast())
}

/// `COALESCE(qual, false)`: no part of it is a qual of its own to a scan that takes quals.
unsafe fn false_if_null(qual: *mut pg_sys::Node) -> *mut pg_sys::Node {
    let mut coalesce = PgBox::<pg_sys::CoalesceExpr>::alloc_node(NodeTag::T_CoalesceExpr);
    coalesce.coalescetype = pg_sys::BOOLOID;
    coalesce.args = pg_sys::lappend(
        pg_sys::lappend(null_mut(), qual.cast()),
        pg_sys::makeBoolConst(false, false).cast(),
    );
    coalesce.location = -1;
    coalesce.into_pg().cast()
}

/// The inverse of a text expression that is a one-to-one function of `operand`.
struct Inverse {
    operand: *mut pg_sys::Node,
    /// Select list items over `allowed`, each step reading the one before and the first a text
    /// key column: as that column they give the operand's value that the expression is the text
    /// for, or NULL if it is that for none. They raise for no text.
    steps: Vec<String>,
}

/// The inverse of request field `i`, `field`, where it is an integer, bigint or uuid cast to
/// text, or an operand under a constant prefix or suffix, itself maybe such an expression. A
/// text gives the value it is written as and no other: '01' reads as 1, which is written '1'.
unsafe fn inverse(field: *mut pg_sys::Node, i: usize, key: &str) -> Option<Inverse> {
    match (*field).type_ {
        NodeTag::T_CoerceViaIO => {
            let cast = field.cast::<pg_sys::CoerceViaIO>();
            let operand = (*cast).arg.cast::<pg_sys::Node>();
            let type_name = match pg_sys::exprType(operand) {
                pg_sys::INT4OID => "integer",
                pg_sys::INT8OID => "bigint",
                pg_sys::UUIDOID => "uuid",
                _ => return None,
            };
            ((*cast).resulttype == pg_sys::TEXTOID).then(|| Inverse {
                operand,
                steps: vec![
                    // Cast outside of CASE, the planner casts no constant text that is not valid.
                    format!(
                        "(case when pg_catalog.pg_input_is_valid(allowed.{key}, '{type_name}') \
                         then allowed.{key} end)::{type_name} as {key}, allowed.{key} as text{i}"
                    ),
                    format!(
                        "case when allowed.{key}::text = allowed.text{i} then allowed.{key} end as {key}"
                    ),
                ],
            })
        }
        NodeTag::T_OpExpr
            if (*field.cast::<pg_sys::OpExpr>()).opfuncid.to_u32() == pg_sys::F_TEXTCAT =>
        {
            let args = PgList::<pg_sys::Node>::from_pg((*field.cast::<pg_sys::OpExpr>()).args);
            let (left, right) = args.iter_ptr().collect_tuple()?;
            let (constant, operand, taken, rest) = match (text_const(left), text_const(right)) {
                (Some(prefix), None) => (prefix, right, "left", "right"),
                (None, Some(suffix)) => (suffix, left, "right", "left"),
                _ => return None,
            };
            let length = constant.chars().count();
            let operand_text = format!(
                "case when pg_catalog.{taken}(allowed.{key}, {length}) = {constant} \
                 then pg_catalog.{rest}(allowed.{key}, -{length}) end as {key}",
                constant = constant.quote_literal()
            );
            // right(text, -0) is ''.
            (length > 0).then(|| {
                let Inverse { operand, steps } = inverse(operand, i, key).unwrap_or(Inverse {
                    operand,
                    steps: vec![],
                });
                Inverse {
                    operand,
                    steps: [vec![operand_text], steps].concat(),
                }
            })
        }
        _ => None,
    }
}

/// A text that every value of the text expression `field` starts with.
unsafe fn constant_prefix(field: *mut pg_sys::Node) -> String {
    if !is_node(field, NodeTag::T_OpExpr)
        || (*field.cast::<pg_sys::OpExpr>()).opfuncid.to_u32() != pg_sys::F_TEXTCAT
    {
        return String::new();
    }
    let args = PgList::<pg_sys::Node>::from_pg((*field.cast::<pg_sys::OpExpr>()).args);
    args.get_ptr(0).map_or_else(String::new, |left| {
        text_const(left).unwrap_or_else(|| constant_prefix(left))
    })
}

/// ` collate ..` under which `operand` is equal by bytes, if it has a collation: its own, as the
/// indexes on it have, where that is deterministic.
unsafe fn equality_collation(operand: *mut pg_sys::Node) -> String {
    if !pg_sys::type_is_collatable(pg_sys::exprType(operand)) {
        return String::new();
    }
    format!(
        " collate {collation}",
        collation = deterministic_collation(operand).unwrap_or_else(|| "\"default\"".to_owned())
    )
}

/// The collation of `operand`, if equal under it is equal by bytes.
unsafe fn deterministic_collation(operand: *mut pg_sys::Node) -> Option<String> {
    let collation = pg_sys::exprCollation(operand);
    (collation != pg_sys::InvalidOid && pg_sys::get_collation_isdeterministic(collation)).then(
        || {
            CStr::from_ptr(pg_sys::generate_collation_name(collation))
                .to_string_lossy()
                .into_owned()
        },
    )
}

/// For the `keys` among request `fields` of the check at place `ordinal`,
///
/// ```sql
/// key IN (
///   WITH keys AS (SELECT DISTINCT key FROM <key_domain>),
///        <CTEs of allowed_query>,
///        enforce<ordinal>_<p>_allowed AS (<allowed_query>)
///   SELECT key FROM enforce<ordinal>_<p>_allowed)
/// ```
///
/// `keys` is the key of each row, `SELECT key FROM <key_domain>`, for an allowed query that
/// selects its keys from it.
///
/// The allowed keys keep their name where more than this reads them (see
/// `select_allowed_read_once`).
unsafe fn allowed_among_key_domain(
    allowed_query: &AllowedQuery,
    key_name: impl Fn(usize) -> String,
    key_domain: *mut pg_sys::Query,
    keys: FieldSet,
    fields: &[*mut pg_sys::Node],
    filters_rows: bool,
) -> *mut pg_sys::SubLink {
    // The key domain is a subquery of the keys CTE of the IN subquery.
    pg_sys::IncrementVarSublevelsUp(key_domain.cast(), 3, 1);

    let key_list = |key: &dyn Fn(usize) -> String| keys.iter().map(key).join(", ");
    let allowed_sublink_query = format!(
        "select ({key_params}) in (\
           with keys({key_columns}) as {keys_query_start}{key_columns} \
             from (select {placeholders}) key_domain{not_null})\
           {ctes}, {allowed_cte_name}({key_columns}) as ({allowed_query}) \
           select {key_columns} from {allowed_cte_name})",
        allowed_cte_name = allowed_query.allowed_cte_name,
        // A query that selects its keys joins the rows that have them, in place.
        keys_query_start = if allowed_query.selects_keys {
            "not materialized (select "
        } else {
            "(select distinct "
        },
        ctes = allowed_query.ctes,
        allowed_query = allowed_query.sql,
        // Compared as the indexes on the key compare it, where that is by bytes as the keys are.
        key_params = key_list(&|i| format!(
            "${param} collate {collation}",
            param = i + 1,
            collation = deterministic_collation(fields[i]).unwrap_or_else(|| "\"C\"".to_owned())
        )),
        key_columns = key_list(&|i| key_name(i).quote_ident()),
        placeholders = key_list(&|i| format!(
            "null::text collate \"C\" as {key}",
            key = key_name(i).quote_ident()
        )),
        // A NULL key allowed would make IN NULL for the keys that are not.
        not_null = if filters_rows {
            String::new()
        } else {
            format!(
                " where {not_null}",
                not_null = keys
                    .iter()
                    .map(|i| format!("{key} is not null", key = key_name(i).quote_ident()))
                    .join(" and ")
            )
        },
    );
    let types = vec![pg_sys::TEXTOID; fields.len()];
    let allowed = inline_expr(&allowed_sublink_query, &types, fields).cast::<pg_sys::SubLink>();
    let placeholder = key_domain_from_item(keys_cte((*allowed).subselect.cast()));
    for (entry, i) in PgList::<pg_sys::TargetEntry>::from_pg((*key_domain).targetList)
        .iter_ptr()
        .zip(keys.iter())
    {
        let name = CString::new(key_name(i)).expect("no NUL in a name");
        (*entry).resname = pg_sys::pstrdup(name.as_ptr());
    }
    (*placeholder).subquery = key_domain;
    allowed
}

/// FROM item `key_domain` of `keys_cte`, a `SELECT .. FROM (<key domain>) key_domain`.
unsafe fn key_domain_from_item(
    keys_cte: *mut pg_sys::CommonTableExpr,
) -> *mut pg_sys::RangeTblEntry {
    PgList::<pg_sys::RangeTblEntry>::from_pg((*(*keys_cte).ctequery.cast::<pg_sys::Query>()).rtable)
        .get_ptr(0)
        .expect("the key domain")
}

/// The quals of `check` before its `key IN (<allowed query>)`, and that, where the query reads
/// its keys from a key domain if `among_key_domain`, and from the rules if not.
unsafe fn allowed_sublink(
    check: *mut pg_sys::Node,
    among_key_domain: bool,
) -> Option<(Vec<*mut pg_sys::Node>, *mut pg_sys::SubLink)> {
    let mut not_null = conjuncts(check, &[]);
    let allowed = not_null.pop()?.cast::<pg_sys::SubLink>();
    (is_node(allowed.cast(), NodeTag::T_SubLink)
        && (*allowed).subLinkType == pg_sys::SubLinkType::ANY_SUBLINK
        && (*(*allowed).subselect.cast::<pg_sys::Query>())
            .cteList
            .is_null()
            != among_key_domain)
        .then_some((not_null, allowed))
}

/// `quals` in order, those of `checks` that are `of_one_key` grouped with the first of them.
unsafe fn group_checks_by_key(
    quals: impl IntoIterator<Item = *mut pg_sys::Node>,
    checks: &[*mut pg_sys::Node],
    of_one_key: impl Fn(*mut pg_sys::Node, *mut pg_sys::Node) -> bool,
) -> Vec<Vec<*mut pg_sys::Node>> {
    let mut groups: Vec<Vec<*mut pg_sys::Node>> = vec![];
    for qual in quals {
        let is_check = |node: &*mut pg_sys::Node| checks.contains(node);
        match groups
            .iter_mut()
            .find(|group| is_check(&qual) && is_check(&group[0]) && of_one_key(group[0], qual))
        {
            Some(group) => group.push(qual),
            None => groups.push(vec![qual]),
        }
    }
    groups
}

/// The `disjuncts` of an OR, with those of `checks` that look one key up in the rules as one
/// semi-join: IN is the OR of its key's equality with each row, so
/// `key IN (<allowed query>) OR key IN (<allowed query>)` is
///
/// ```sql
/// key IN (<allowed query> UNION ALL <allowed query>)
/// ```
pub(super) unsafe fn union_allowed(
    disjuncts: impl IntoIterator<Item = *mut pg_sys::Node>,
    checks: &[*mut pg_sys::Node],
) -> Vec<*mut pg_sys::Node> {
    let of_one_key = |a: *mut pg_sys::Node, b: *mut pg_sys::Node| {
        let (Some((a_not_null, a_allowed)), Some((b_not_null, b_allowed))) =
            (allowed_sublink(a, false), allowed_sublink(b, false))
        else {
            return false;
        };
        pg_sys::equal((*a_allowed).testexpr.cast(), (*b_allowed).testexpr.cast())
            && a_not_null.len() == b_not_null.len()
            && a_not_null
                .iter()
                .zip(&b_not_null)
                .all(|(&a, &b)| pg_sys::equal(a.cast(), b.cast()))
    };
    group_checks_by_key(disjuncts, checks, of_one_key)
        .into_iter()
        .map(|group| {
            if let [check, _, ..] = group[..] {
                let (_, allowed) = allowed_sublink(check, false).expect("a check of one key");
                let subselects = group
                    .iter()
                    .map(|&check| allowed_sublink(check, false).expect("a check of one key").1)
                    .map(|allowed| (*allowed).subselect.cast::<pg_sys::Query>())
                    .collect_vec();
                (*allowed).subselect = union_all(&subselects).cast();
            }
            group[0]
        })
        .collect()
}

/// The `conjuncts` of an AND, with those of `checks` that decide one key among one key domain
/// as one semi-join. A check decides each key by itself, so the keys that all allow are those
/// the last allows among those the one before it allows, and so on from the key domain:
///
/// ```sql
/// key IN (
///   WITH keys AS (..),
///        enforce1_p_allowed AS (<allowed query among keys>),
///        enforce2_p_allowed AS (<allowed query among enforce1_p_allowed>)
///   SELECT key FROM enforce2_p_allowed)
/// ```
pub(super) unsafe fn chain_allowed(
    conjuncts: impl IntoIterator<Item = *mut pg_sys::Node>,
    checks: &[*mut pg_sys::Node],
) -> Vec<*mut pg_sys::Node> {
    let of_one_key = |a: *mut pg_sys::Node, b: *mut pg_sys::Node| {
        let (Some((_, a_allowed)), Some((_, b_allowed))) =
            (allowed_sublink(a, true), allowed_sublink(b, true))
        else {
            return false;
        };
        let (a_query, b_query) = ((*a_allowed).subselect.cast(), (*b_allowed).subselect.cast());
        let (keys, a_allowed_cte, b_allowed_cte) = (
            keys_cte(a_query),
            allowed_cte(a_query),
            allowed_cte(b_query),
        );
        pg_sys::equal((*a_allowed).testexpr.cast(), (*b_allowed).testexpr.cast())
            && pg_sys::equal(
                (*key_domain_from_item(keys)).subquery.cast(),
                (*key_domain_from_item(keys_cte(b_query))).subquery.cast(),
            )
            // The keys a check allows are read as the key domain is.
            && [a_allowed_cte, b_allowed_cte].iter().all(|&allowed| {
                pg_sys::equal((*keys).ctecoltypes.cast(), (*allowed).ctecoltypes.cast())
                    && pg_sys::equal(
                        (*keys).ctecolcollations.cast(),
                        (*allowed).ctecolcollations.cast(),
                    )
            })
    };
    group_checks_by_key(conjuncts, checks, of_one_key)
        .into_iter()
        .map(|group| {
            let (not_null, allowed): (Vec<_>, Vec<_>) = group
                .iter()
                .filter(|_| group.len() > 1)
                .map(|&check| allowed_sublink(check, true).expect("a check of one key"))
                .unzip();
            let Some(&first_allowed) = allowed.first() else {
                return group[0];
            };
            let subselects = allowed
                .iter()
                .map(|&allowed| (*allowed).subselect.cast::<pg_sys::Query>())
                .collect_vec();
            (*first_allowed).subselect = chain_among_keys(&subselects).cast();
            let not_null = not_null
                .into_iter()
                .flatten()
                .fold(null_mut(), |list, test| {
                    pg_sys::list_append_unique(list, test.cast())
                });
            make_and(
                PgList::<pg_sys::Node>::from_pg(not_null)
                    .iter_ptr()
                    .chain([first_allowed.cast()]),
            )
        })
        .collect()
}

/// Whether `query` returns the first rows of its FROM and WHERE in an order: a top-k.
unsafe fn is_top_k(query: *mut pg_sys::Query) -> bool {
    reads_only(query)
        && !(*query).sortClause.is_null()
        && !(*query).limitCount.is_null()
        && !(*query).hasAggs
        && !(*query).hasWindowFuncs
        && !(*query).hasTargetSRFs
        && (*query).groupClause.is_null()
        && (*query).groupingSets.is_null()
        && (*query).havingQual.is_null()
        && (*query).distinctClause.is_null()
}

/// Whether a scan may return the rows of `query`, a top-k, in its order: its first ORDER BY
/// expression is a column that an ordered index has, the result of an operator that indexes
/// order by, ascending, or of a function that is not built in, as the scan of an extension may
/// order by its own.
unsafe fn may_scan_in_order(query: *mut pg_sys::Query) -> bool {
    let sort = PgList::<pg_sys::SortGroupClause>::from_pg((*query).sortClause)
        .get_ptr(0)
        .expect("the ORDER BY of a top-k");
    let ranking = pg_sys::get_sortgroupclause_expr(sort, (*query).targetList);
    let ranking = pg_sys::flatten_join_alias_vars(null_mut(), query, ranking);
    let ranking = pg_sys::strip_implicit_coercions(ranking);
    match (*ranking).type_ {
        NodeTag::T_Var => some_index_has(query, ranking.cast(), |index_am, _| index_am.amcanorder),
        NodeTag::T_OpExpr => {
            let ascending = pg_sys::lookup_type_cache(
                pg_sys::exprType(ranking),
                pg_sys::TYPECACHE_LT_OPR as c_int,
            );
            (*sort).sortop == (*ascending).lt_opr
                && orders_an_index((*ranking.cast::<pg_sys::OpExpr>()).opno)
        }
        NodeTag::T_FuncExpr => {
            (*ranking.cast::<pg_sys::FuncExpr>()).funcid.to_u32() >= pg_sys::FirstNormalObjectId
        }
        _ => false,
    }
}

/// Whether an index looks the rows of `query` up by values of `column`, one of its columns:
/// one that has it as its first key, or as a later one where the WHERE gives the first a value.
unsafe fn looks_up_by(query: *mut pg_sys::Query, column: *mut pg_sys::Var) -> bool {
    let attribute_of_table = |operand: *mut pg_sys::Node| {
        let operand = pg_sys::strip_implicit_coercions(operand).cast::<pg_sys::Var>();
        (is_node(operand.cast(), NodeTag::T_Var)
            && (*operand).varno == (*column).varno
            && (*operand).varlevelsup == 0)
            .then(|| (*operand).varattno)
    };
    // `column = value` and `column = ANY (values)`, of values that read no row.
    let with_value = conjuncts((*(*query).jointree).quals, &[])
        .into_iter()
        .filter_map(|qual| {
            let (operator, args) = match (*qual).type_ {
                NodeTag::T_OpExpr => {
                    let equality = qual.cast::<pg_sys::OpExpr>();
                    ((*equality).opno, (*equality).args)
                }
                NodeTag::T_ScalarArrayOpExpr
                    if (*qual.cast::<pg_sys::ScalarArrayOpExpr>()).useOr =>
                {
                    let any = qual.cast::<pg_sys::ScalarArrayOpExpr>();
                    ((*any).opno, (*any).args)
                }
                _ => return None,
            };
            let (operand, value) = PgList::<pg_sys::Node>::from_pg(args)
                .iter_ptr()
                .collect_tuple()?;
            let attribute = attribute_of_table(operand)?;
            (!pg_sys::contain_var_clause(value)
                && pg_sys::op_mergejoinable(operator, pg_sys::exprType(operand)))
            .then_some(attribute)
        })
        .collect_vec();
    some_index_has(query, column, |index_am, keys_before| {
        index_am.amsearcharray
            && keys_before
                .first()
                .is_none_or(|key| with_value.contains(key))
    })
}

/// Whether an index of its table has `column`, a column of `query`, among its keys and
/// `is_such`, by its access method and the keys before the column.
unsafe fn some_index_has(
    query: *mut pg_sys::Query,
    column: *mut pg_sys::Var,
    is_such: impl Fn(&pg_sys::IndexAmRoutine, &[pg_sys::AttrNumber]) -> bool,
) -> bool {
    if (*column).varlevelsup != 0 {
        return false;
    }
    let table = PgList::<pg_sys::RangeTblEntry>::from_pg((*query).rtable)
        .get_ptr((*column).varno as usize - 1)
        .expect("the range table entry of a column");
    if (*table).rtekind != pg_sys::RTEKind::RTE_RELATION {
        return false;
    }
    // The query holds a lock on its tables.
    let relation = pg_sys::table_open((*table).relid, pg_sys::NoLock as c_int);
    let has = PgList::<Oid>::from_pg(pg_sys::RelationGetIndexList(relation))
        .iter_oid()
        .any(|index| {
            let index = pg_sys::index_open(index, pg_sys::AccessShareLock as c_int);
            let keys = (*(*index).rd_index)
                .indkey
                .values
                .as_slice((*(*index).rd_index).indnkeyatts as usize);
            let has = keys
                .iter()
                .position(|&key| key == (*column).varattno)
                .is_some_and(|at| is_such(&*(*index).rd_indam, &keys[..at]));
            pg_sys::index_close(index, pg_sys::NoLock as c_int);
            has
        });
    pg_sys::table_close(relation, pg_sys::NoLock as c_int);
    has
}

/// Whether some index returns rows in the order of `operator`'s result, e.g. a distance.
unsafe fn orders_an_index(operator: Oid) -> bool {
    let strategies = pg_sys::SearchSysCacheList(
        pg_sys::SysCacheIdentifier::AMOPOPID as c_int,
        1,
        operator.into(),
        pg_sys::Datum::from(0),
        pg_sys::Datum::from(0),
    );
    let orders = (*strategies)
        .members
        .as_slice((*strategies).n_members as usize)
        .iter()
        .any(|&member| {
            let strategy =
                pg_sys::GETSTRUCT(&raw mut (*member).tuple).cast::<pg_sys::FormData_pg_amop>();
            (*strategy).amoppurpose == pg_sys::AMOP_ORDER as c_char
        });
    pg_sys::ReleaseCatCacheList(strategies);
    orders
}

/// Turns each `<tests> AND key IN (WITH .. SELECT key FROM <allowed>)` of `checks` among the
/// conjuncts of the WHERE of `query`, if a top-k that a scan may return in order, into
///
/// ```sql
/// COALESCE(<tests> AND key IN (WITH .. SELECT key FROM <allowed>), false)
/// ```
///
/// which the planner keeps a filter that probes the hashed keys, so that the rows may come in
/// the order of an index and stop at the LIMIT. As a join, they come in that order only where
/// each is compared with every allowed key. A top-k that sorts its rows stays the join, which
/// may look the rows of the allowed keys up in an index.
///
/// With no key allowed, such a scan would read every row to return none. The CTEs become those
/// of `query` where they can (see `raise_ctes`), for the keys to be read once by the filter
/// and by a test that the planner evaluates before the scan:
///
/// ```sql
/// WITH .., <allowed> AS MATERIALIZED (..)
/// SELECT .. WHERE EXISTS (SELECT FROM <allowed>)
///   AND COALESCE(<tests> AND key IN (SELECT key FROM <allowed>), false)
/// ```
pub(super) unsafe fn filter_top_k_by_allowed_among_keys(
    query: *mut pg_sys::Query,
    checks: &[*mut pg_sys::Node],
) {
    let Some(jointree) = (*query).jointree.as_mut() else {
        return;
    };
    let checks = checks
        .iter()
        .filter_map(|&check| allowed_sublink(check, true))
        .collect_vec();
    let quals = conjuncts(jointree.quals, &[]);
    let filters = checks
        .iter()
        .map(|&(_, allowed)| allowed)
        .filter(|&allowed| quals.contains(&allowed.cast()))
        .collect_vec();
    if filters.is_empty() || !is_top_k(query) || !may_scan_in_order(query) {
        return;
    }
    let of_one_key = |a: *mut pg_sys::SubLink, b: *mut pg_sys::SubLink| {
        pg_sys::equal((*a).testexpr.cast(), (*b).testexpr.cast())
    };
    // The tests of a check chained into another are that one's.
    let tests = |filter: *mut pg_sys::SubLink| {
        checks
            .iter()
            .filter(|&&(_, allowed)| {
                filters.iter().find(|&&first| of_one_key(first, allowed)) == Some(&filter)
            })
            .flat_map(|(not_null, _)| not_null)
            .copied()
            .filter(|test| quals.contains(test))
            .collect_vec()
    };
    let tests = filters
        .iter()
        .map(|&filter| (filter.cast::<pg_sys::Node>(), tests(filter)))
        .collect_vec();
    jointree.quals = make_and(quals.into_iter().flat_map(|qual| {
        if tests.iter().any(|(_, tests)| tests.contains(&qual)) {
            return vec![];
        }
        let Some((_, tests)) = tests.iter().find(|&&(filter, _)| filter == qual) else {
            return vec![qual];
        };
        let allowed_query = (*qual.cast::<pg_sys::SubLink>()).subselect.cast();
        let any_allowed = raise_ctes(allowed_query, query).then(|| {
            let mut any_allowed = PgBox::<pg_sys::SubLink>::alloc_node(NodeTag::T_SubLink);
            any_allowed.subLinkType = pg_sys::SubLinkType::EXISTS_SUBLINK;
            let selects_allowed = pg_sys::copyObjectImpl(allowed_query.cast());
            (*selects_allowed.cast::<pg_sys::Query>()).targetList = null_mut();
            any_allowed.subselect = selects_allowed.cast();
            any_allowed.location = -1;
            any_allowed.into_pg().cast()
        });
        let filter = false_if_null(make_and(tests.iter().copied().chain([qual])));
        any_allowed.into_iter().chain([filter]).collect()
    }));
}

/// Makes the CTEs of `allowed_among_keys`, a `WITH .. SELECT key FROM <allowed>` that is a
/// subquery of `query`, CTEs of `query`, the last of them materialized, and returns whether it
/// did. It does not where a CTE of `query` has the name of one of them, or where one reads a
/// column of an enclosing query, as it would be read again for each row of that.
unsafe fn raise_ctes(allowed_among_keys: *mut pg_sys::Query, query: *mut pg_sys::Query) -> bool {
    let cte_list = |query: *mut pg_sys::Query| {
        PgList::<pg_sys::CommonTableExpr>::from_pg((*query).cteList)
            .iter_ptr()
            .collect_vec()
    };
    let ctes = cte_list(allowed_among_keys);
    let name = |cte: &*mut pg_sys::CommonTableExpr| CStr::from_ptr((**cte).ctename);
    let named_alike = cte_list(query)
        .iter()
        .any(|cte| ctes.iter().any(|raised| name(raised) == name(cte)));
    let mut depth = 0u32;
    if named_alike
        || ctes
            .iter()
            .any(|&cte| reads_enclosing_query((*cte).ctequery, (&raw mut depth).cast()))
    {
        return false;
    }
    for &cte in &ctes {
        // The references among the CTEs stay one query up, the others come one nearer.
        let mut references = CteReferences {
            levels_up: 1,
            visit: &mut |reference: *mut pg_sys::RangeTblEntry| (*reference).ctelevelsup += 1,
        };
        visit_cte_references((*cte).ctequery, (&raw mut references).cast());
        pg_sys::IncrementVarSublevelsUp((*cte).ctequery, -1, 1);
        (*query).cteList = pg_sys::lappend((*query).cteList, cte.cast());
    }
    let allowed = *ctes.last().expect("the CTE of the keys allowed");
    (*allowed).ctematerialized = pg_sys::CTEMaterialize::CTEMaterializeAlways;
    // The filter and the test that there is a key.
    (*allowed).cterefcount = 2;
    (*allowed_among_keys).cteList = null_mut();
    for reference in
        PgList::<pg_sys::RangeTblEntry>::from_pg((*allowed_among_keys).rtable).iter_ptr()
    {
        (*reference).ctelevelsup = 1;
    }
    true
}

/// Whether `node` reads a column of a query above the one it is of. `context` is how many
/// queries of `node` enclose it, a `u32`.
#[pg_guard]
unsafe extern "C-unwind" fn reads_enclosing_query(
    node: *mut pg_sys::Node,
    context: *mut c_void,
) -> bool {
    let depth = context.cast::<u32>();
    match node.as_ref().map(|node| node.type_) {
        Some(NodeTag::T_Var) => (*node.cast::<pg_sys::Var>()).varlevelsup >= *depth,
        Some(NodeTag::T_Query) => {
            *depth += 1;
            let reads = pg_sys::query_tree_walker_impl(
                node.cast(),
                Some(reads_enclosing_query),
                context,
                0,
            );
            *depth -= 1;
            reads
        }
        _ => pg_sys::expression_tree_walker_impl(node, Some(reads_enclosing_query), context),
    }
}

/// Turns each `key IN (WITH .., <allowed> AS (<allowed query>) SELECT key FROM <allowed>)` of
/// `checks` in `query`, where nothing else reads `<allowed>`, into
///
/// ```sql
/// key IN (WITH .. <allowed query>)
/// ```
pub(super) unsafe fn select_allowed_read_once(
    query: *mut pg_sys::Query,
    checks: &[*mut pg_sys::Node],
) {
    let allowed_among_keys = checks
        .iter()
        .filter_map(|&check| allowed_sublink(check, true))
        .map(|(_, allowed)| allowed.cast::<pg_sys::Node>())
        .collect_vec();
    // A check chained into another is no longer of the query.
    let mut of_query = vec![];
    any_node(query.cast(), |node| {
        if allowed_among_keys.contains(&node) {
            of_query.push(node.cast::<pg_sys::SubLink>());
        }
        false
    });
    for allowed in of_query {
        let named = (*allowed).subselect.cast::<pg_sys::Query>();
        let allowed_cte = allowed_cte(named);
        if (*allowed_cte).cterefcount != 1 {
            continue;
        }
        let allowed_query = (*allowed_cte).ctequery.cast::<pg_sys::Query>();
        pg_sys::IncrementVarSublevelsUp(allowed_query.cast(), -1, 1);
        (*allowed_query).cteList = pg_sys::list_delete_last((*named).cteList);
        (*allowed).subselect = allowed_query.cast();
    }
}

/// The keys CTE of `allowed_among_keys`, a `WITH keys AS (..) <allowed query>`.
unsafe fn keys_cte(allowed_among_keys: *mut pg_sys::Query) -> *mut pg_sys::CommonTableExpr {
    PgList::<pg_sys::CommonTableExpr>::from_pg((*allowed_among_keys).cteList)
        .get_ptr(0)
        .expect("the keys CTE")
}

/// `select` list of NULLs with the types and collations of the columns of `query`.
unsafe fn null_columns(query: *mut pg_sys::Query) -> String {
    PgList::<pg_sys::TargetEntry>::from_pg((*query).targetList)
        .iter_ptr()
        .filter(|&entry| !(*entry).resjunk)
        .enumerate()
        .map(|(i, entry)| {
            let column = (*entry).expr.cast::<pg_sys::Node>();
            let column_type = pg_sys::format_type_with_typemod(
                pg_sys::exprType(column),
                pg_sys::exprTypmod(column),
            );
            let collation = pg_sys::exprCollation(column);
            format!(
                "null::{column_type}{collation} as k{n}",
                column_type = CStr::from_ptr(column_type).to_string_lossy(),
                collation = if collation == pg_sys::InvalidOid {
                    String::new()
                } else {
                    let name = CStr::from_ptr(pg_sys::generate_collation_name(collation));
                    format!(" collate {name}", name = name.to_string_lossy())
                },
                n = i + 1
            )
        })
        .join(", ")
}

/// `queries[0] UNION ALL queries[1] ..`, of queries that return columns of the same types.
unsafe fn union_all(queries: &[*mut pg_sys::Query]) -> *mut pg_sys::Query {
    let columns = null_columns(queries[0]);
    let union_query = queries
        .iter()
        .map(|_| format!("select {columns}"))
        .join(" union all ");
    let union = parse_query(&union_query, &[]);
    for (placeholder, &query) in PgList::<pg_sys::RangeTblEntry>::from_pg((*union).rtable)
        .iter_ptr()
        .zip(queries)
    {
        pg_sys::IncrementVarSublevelsUp(query.cast(), 1, 1);
        (*placeholder).subquery = query;
    }
    union
}

/// The CTE of `allowed_among_keys` that selects the keys its check allows: the last.
unsafe fn allowed_cte(allowed_among_keys: *mut pg_sys::Query) -> *mut pg_sys::CommonTableExpr {
    PgList::<pg_sys::CommonTableExpr>::from_pg((*allowed_among_keys).cteList)
        .iter_ptr()
        .last()
        .expect("the CTE of the keys allowed")
}

/// The last of `queries`, which each are `WITH keys AS (..), <CTEs>, <allowed> AS (..) SELECT ..
/// FROM <allowed>` with the same keys CTE, with the CTEs of all: those of each query read the
/// keys that the query before it allows instead of `keys`, or of a CTE selecting some of
/// `keys`. A CTE that an earlier one equals is that one.
unsafe fn chain_among_keys(queries: &[*mut pg_sys::Query]) -> *mut pg_sys::Query {
    let cte_list = |query: *mut pg_sys::Query| {
        PgList::<pg_sys::CommonTableExpr>::from_pg((*query).cteList)
            .iter_ptr()
            .collect_vec()
    };
    let mut ctes = cte_list(queries[0]);
    for (&decided_before, &query) in queries.iter().tuple_windows() {
        let candidates = allowed_cte(decided_before);
        (*candidates).cterefcount = 0;
        let keys = (*keys_cte(query)).ctename;
        let mut renamed = vec![(keys, candidates)];
        let allowed = allowed_cte(query);
        for cte in cte_list(query).into_iter().skip(1) {
            // The keys that the check would decide among (see `Model::compile_allowed_query`)
            // are those allowed before it too.
            let mut selects_keys = false;
            let mut references = CteReferences {
                levels_up: 1,
                visit: &mut |reference: *mut pg_sys::RangeTblEntry| {
                    selects_keys |= CStr::from_ptr((*reference).ctename) == CStr::from_ptr(keys);
                },
            };
            visit_cte_references((*cte).ctequery, (&raw mut references).cast());
            if selects_keys && cte != allowed {
                renamed.push(((*cte).ctename, candidates));
                continue;
            }
            let mut references = CteReferences {
                levels_up: 1,
                visit: &mut |reference: *mut pg_sys::RangeTblEntry| {
                    let name = CStr::from_ptr((*reference).ctename);
                    if let Some(&(_, renamed_to)) = renamed
                        .iter()
                        .find(|&&(from, _)| CStr::from_ptr(from) == name)
                    {
                        (*reference).ctename = pg_sys::pstrdup((*renamed_to).ctename);
                        if renamed_to == candidates {
                            (*candidates).cterefcount += 1;
                        } else if (*reference).alias.is_null() {
                            // The CTE equal to its own is known by its name; the candidates
                            // stay `keys`.
                            (*(*reference).eref).aliasname = pg_sys::pstrdup((*renamed_to).ctename);
                        }
                    }
                },
            };
            visit_cte_references((*cte).ctequery, (&raw mut references).cast());
            let equal_cte = ctes.iter().copied().find(|&listed| {
                (*listed).ctematerialized == (*cte).ctematerialized
                    && pg_sys::equal((*listed).ctequery.cast(), (*cte).ctequery.cast())
            });
            match equal_cte {
                Some(listed) => {
                    (*listed).cterefcount += (*cte).cterefcount;
                    renamed.push(((*cte).ctename, listed));
                }
                None => ctes.push(cte),
            }
        }
    }
    let chained = *queries.last().expect("a query");
    (*chained).cteList = ctes
        .into_iter()
        .fold(null_mut(), |list, cte| pg_sys::lappend(list, cte.cast()));
    chained
}

/// The references to the CTEs of one query from the queries below it.
struct CteReferences<'a> {
    /// How many queries above the query being walked that query is.
    levels_up: u32,
    visit: &'a mut dyn FnMut(*mut pg_sys::RangeTblEntry),
}

/// Visits the references of `node` that `context`, a `CteReferences`, is of.
#[pg_guard]
unsafe extern "C-unwind" fn visit_cte_references(
    node: *mut pg_sys::Node,
    context: *mut c_void,
) -> bool {
    if !is_node(node, NodeTag::T_Query) {
        return pg_sys::expression_tree_walker_impl(node, Some(visit_cte_references), context);
    }
    let query = node.cast::<pg_sys::Query>();
    let references = context.cast::<CteReferences>();
    for rte in PgList::<pg_sys::RangeTblEntry>::from_pg((*query).rtable).iter_ptr() {
        if (*rte).rtekind == pg_sys::RTEKind::RTE_CTE
            && (*rte).ctelevelsup == (*references).levels_up
        {
            ((*references).visit)(rte);
        }
    }
    (*references).levels_up += 1;
    let found = pg_sys::query_tree_walker_impl(query, Some(visit_cte_references), context, 0);
    (*references).levels_up -= 1;
    found
}

/// Drops the CTEs of `query` that nothing in it reads.
unsafe fn drop_unread_ctes(query: *mut pg_sys::Query) {
    let unread = |query: *mut pg_sys::Query| {
        PgList::<pg_sys::CommonTableExpr>::from_pg((*query).cteList)
            .iter_ptr()
            .find(|&cte| {
                let mut is_read = false;
                let mut references = CteReferences {
                    levels_up: 0,
                    visit: &mut |reference: *mut pg_sys::RangeTblEntry| {
                        is_read |=
                            CStr::from_ptr((*reference).ctename) == CStr::from_ptr((*cte).ctename)
                    },
                };
                visit_cte_references(query.cast(), (&raw mut references).cast());
                !is_read
            })
    };
    while let Some(cte) = unread(query) {
        (*query).cteList = pg_sys::list_delete_ptr((*query).cteList, cte.cast());
    }
}

/// Whether `query` only reads. A statement that locks rows decides a row again by the values
/// another transaction gave it, with the rows it was first joined with.
pub(super) unsafe fn reads_only(query: *mut pg_sys::Query) -> bool {
    (*query).commandType == pg_sys::CmdType::CMD_SELECT
        && (*query).rowMarks.is_null()
        && (*query).setOperations.is_null()
        && !(*query).hasModifyingCTE
}

/// Whether `query` returns the same rows, each any number of times, when a row of its FROM and
/// WHERE repeats.
pub(super) unsafe fn rows_may_repeat(query: *mut pg_sys::Query) -> bool {
    reads_only(query)
        && !(*query).hasAggs
        && !(*query).hasWindowFuncs
        && !(*query).hasTargetSRFs
        && (*query).groupClause.is_null()
        && (*query).groupingSets.is_null()
        && (*query).havingQual.is_null()
        && (*query).distinctClause.is_null()
        && (*query).limitOffset.is_null()
        && (*query).limitCount.is_null()
        && !pg_sys::contain_volatile_functions(query.cast())
}

/// `SELECT key_fields FROM ..`: a query returning the key of every row of `query` that a call
/// at `site` with `key_fields` is decided for, and maybe of others. None if no query can tell
/// them from what `query` reads.
unsafe fn key_domain(
    query: *mut pg_sys::Query,
    key_fields: &[*mut pg_sys::Node],
    site: Site,
    enclosing_reads: usize,
) -> Option<*mut pg_sys::Query> {
    let of_rows = |&field: &*mut pg_sys::Node| {
        !pg_sys::contain_agg_clause(field)
            && !pg_sys::contain_window_function(field)
            && !pg_sys::expression_returns_set(field)
            && !pg_sys::checkExprHasSubLink(field)
            && !reads_group_rte(query, field)
    };
    if !key_fields.iter().all(of_rows) {
        return None;
    }
    let domain = pg_sys::copyObjectImpl(query.cast()).cast::<pg_sys::Query>();
    (*domain).targetList = null_mut();
    let rtable = PgList::<pg_sys::RangeTblEntry>::from_pg((*domain).rtable);
    let key_fields = match site {
        Site::JoinedRows => {
            let quals = &raw mut (*(*domain).jointree).quals;
            let kept = conjuncts(*quals, &[])
                .into_iter()
                .filter(|&qual| {
                    !qual.is_null()
                        && !any_node(qual, |node| super::is_enforce(node))
                        && !pg_sys::contain_volatile_functions(qual)
                        && !keeps_most_keys(domain, qual, key_fields)
                })
                .collect_vec();
            *quals = if kept.is_empty() {
                null_mut()
            } else {
                make_and(kept)
            };
            key_fields
                .iter()
                .map(|&field| pg_sys::copyObjectImpl(field.cast()).cast())
                .collect_vec()
        }
        Site::TableRows => {
            let all_relids = (1..=rtable.len() as c_int).fold(null_mut(), |relids, rti| {
                pg_sys::bms_add_member(relids, rti)
            });
            let key_fields = key_fields
                .iter()
                .map(|&field| {
                    let field = pg_sys::flatten_join_alias_vars(null_mut(), domain, field);
                    pg_sys::remove_nulling_relids(field, all_relids, null_mut())
                })
                .collect_vec();
            let fields_list = key_fields.iter().fold(null_mut(), |list, &field| {
                pg_sys::lappend(list, field.cast())
            });
            let relids = pg_sys::pull_varnos(null_mut(), fields_list.cast());
            let read = (1..=rtable.len() as c_int)
                .filter(|&rti| pg_sys::bms_is_member(rti, relids))
                .collect_vec();
            if read.iter().any(|&rti| {
                (*rtable
                    .get_ptr(rti as usize - 1)
                    .expect("a range table entry"))
                .lateral
            }) {
                return None;
            }
            let from_list = read.iter().fold(null_mut(), |list, &rti| {
                let mut table = PgBox::<pg_sys::RangeTblRef>::alloc_node(NodeTag::T_RangeTblRef);
                table.rtindex = rti;
                pg_sys::lappend(list, table.into_pg().cast())
            });
            (*domain).jointree = pg_sys::makeFromExpr(from_list, null_mut());
            for rte in rtable.iter_ptr() {
                (*rte).securityQuals = null_mut();
                // The tables are read as they are, not as the query joins them.
                (*rte).jointype = pg_sys::JoinType::JOIN_INNER;
            }
            key_fields
        }
    };
    (*domain).groupClause = null_mut();
    (*domain).groupingSets = null_mut();
    (*domain).groupDistinct = false;
    (*domain).havingQual = null_mut();
    (*domain).windowClause = null_mut();
    (*domain).distinctClause = null_mut();
    (*domain).hasDistinctOn = false;
    (*domain).sortClause = null_mut();
    (*domain).limitOffset = null_mut();
    (*domain).limitCount = null_mut();
    (*domain).hasAggs = false;
    (*domain).hasWindowFuncs = false;
    (*domain).hasTargetSRFs = false;
    #[cfg(feature = "pg18")]
    {
        (*domain).hasGroupRTE = false;
    }
    for rte in rtable.iter_ptr() {
        (*rte).tablesample = null_mut();
        // No grouping is left to read through it, and a pulled up subquery must have none.
        #[cfg(feature = "pg18")]
        if (*rte).rtekind == pg_sys::RTEKind::RTE_GROUP {
            (*rte).rtekind = pg_sys::RTEKind::RTE_RESULT;
            (*rte).groupexprs = null_mut();
        }
    }
    drop_unread_ctes(domain);
    // What it reads returns the same rows each time it is read.
    let repeatable = !pg_sys::contain_volatile_functions(domain.cast())
        && !any_node(domain.cast(), |node| match (*node).type_ {
            NodeTag::T_TableSampleClause => true,
            NodeTag::T_Query => {
                let subquery = node.cast::<pg_sys::Query>();
                !(*subquery).limitCount.is_null()
                    || !(*subquery).limitOffset.is_null()
                    || (*subquery).hasDistinctOn
            }
            _ => false,
        });
    if !repeatable {
        return None;
    }
    // Its own calls are rewritten, not those of the key fields, which are this call's.
    super::rewrite_query(domain, enclosing_reads, false);
    (*domain).targetList =
        key_fields
            .into_iter()
            .enumerate()
            .fold(null_mut(), |list, (i, field)| {
                let mut collated = PgBox::<pg_sys::CollateExpr>::alloc_node(NodeTag::T_CollateExpr);
                collated.arg = field.cast();
                collated.collOid = pg_sys::C_COLLATION_OID;
                collated.location = -1;
                let entry = pg_sys::makeTargetEntry(
                    collated.into_pg().cast(),
                    i as i16 + 1,
                    null_mut(),
                    false,
                );
                pg_sys::lappend(list, entry.cast())
            });
    Some(domain)
}

/// The most rows of a table that a column may be NULL in for a test of it to keep most keys.
const FEW_NULLS: f32 = 0.1;

/// Whether `qual` is `column IS NOT NULL` of a table column of `query` that `key_fields` do not
/// read and that is NULL in few rows, by its statistics. A key domain without the test has few
/// more keys and need not read the column, so an index that has the key may give it.
unsafe fn keeps_most_keys(
    query: *mut pg_sys::Query,
    qual: *mut pg_sys::Node,
    key_fields: &[*mut pg_sys::Node],
) -> bool {
    let test = qual.cast::<pg_sys::NullTest>();
    if !is_node(qual, NodeTag::T_NullTest)
        || (*test).nulltesttype != pg_sys::NullTestType::IS_NOT_NULL
        || !is_node((*test).arg.cast(), NodeTag::T_Var)
    {
        return false;
    }
    let column = (*test).arg.cast::<pg_sys::Var>();
    let reads_column = |&field: &*mut pg_sys::Node| {
        any_node(field, |node| pg_sys::equal(node.cast(), column.cast()))
    };
    if (*column).varlevelsup != 0 || key_fields.iter().any(reads_column) {
        return false;
    }
    let table = PgList::<pg_sys::RangeTblEntry>::from_pg((*query).rtable)
        .get_ptr((*column).varno as usize - 1)
        .expect("the range table entry of a column");
    (*table).rtekind == pg_sys::RTEKind::RTE_RELATION
        && [false, true].into_iter().any(|inherited| {
            let statistics = pg_sys::SearchSysCache3(
                pg_sys::SysCacheIdentifier::STATRELATTINH as c_int,
                (*table).relid.into(),
                (*column).varattno.into(),
                inherited.into(),
            );
            if statistics.is_null() {
                return false;
            }
            let null_fraction = (*pg_sys::GETSTRUCT(statistics)
                .cast::<pg_sys::FormData_pg_statistic>())
            .stanullfrac;
            pg_sys::ReleaseSysCache(statistics);
            null_fraction <= FEW_NULLS
        })
}

/// Whether `expr` reads a grouping column of `query` through its RTE_GROUP entry.
unsafe fn reads_group_rte(query: *mut pg_sys::Query, expr: *mut pg_sys::Node) -> bool {
    #[cfg(feature = "pg18")]
    {
        let rtable = PgList::<pg_sys::RangeTblEntry>::from_pg((*query).rtable);
        let relids = pg_sys::pull_varnos(null_mut(), expr);
        rtable.iter_ptr().enumerate().any(|(i, rte)| {
            (*rte).rtekind == pg_sys::RTEKind::RTE_GROUP
                && pg_sys::bms_is_member(i as c_int + 1, relids)
        })
    }
    #[cfg(not(feature = "pg18"))]
    {
        let _ = (query, expr);
        false
    }
}

/// Whether `expr` reads a column, of its query or an enclosing one.
pub(super) unsafe fn reads_column(expr: *mut pg_sys::Node) -> bool {
    any_node(expr, |node| {
        matches!((*node).type_, NodeTag::T_Var | NodeTag::T_Query)
    })
}

/// The expression `select_query`, a SELECT of one expression with parameters of `types`, reading
/// rule tables as their owner and with its parameters replaced by `elements`.
pub(super) unsafe fn inline_expr(
    select_query: &str,
    types: &[Oid],
    elements: &[*mut pg_sys::Node],
) -> *mut pg_sys::Node {
    inline_node(parse_select(select_query, types)[0], elements)
}

/// `node`, parsed with parameters, reading rule tables as their owner and with its parameters
/// replaced by `elements`.
pub(super) unsafe fn inline_node(
    node: *mut pg_sys::Node,
    elements: &[*mut pg_sys::Node],
) -> *mut pg_sys::Node {
    check_as_owner(node);
    let mut substitution = Substitution::new(elements);
    substitute(node, (&raw mut substitution).cast())
}

/// Rule tables read by the inserted subqueries are checked as role pgcasbin_owner, as
/// pgcasbin.enforce() itself reads them.
unsafe fn check_as_owner(expr: *mut pg_sys::Node) {
    let (_, owner) = crate::model::model_relid_and_owner();
    any_node(expr, |node| {
        if is_node(node, NodeTag::T_Query) {
            let query = node.cast::<pg_sys::Query>();
            for info in
                PgList::<pg_sys::RTEPermissionInfo>::from_pg((*query).rteperminfos).iter_ptr()
            {
                (*info).checkAsUser = owner;
            }
        }
        false
    });
}

struct Substitution<'request> {
    elements: &'request [*mut pg_sys::Node],
    depth: u32,
    /// Set when an expression with a subquery was put into the query being mutated.
    sublinks: bool,
}

impl<'request> Substitution<'request> {
    fn new(elements: &'request [*mut pg_sys::Node]) -> Self {
        Substitution {
            elements,
            depth: 0,
            sublinks: false,
        }
    }
}

/// Replaces parameters $1..$n by the request expressions, adjusting their outer references
/// for the subquery level they land in.
#[pg_guard]
unsafe extern "C-unwind" fn substitute(
    node: *mut pg_sys::Node,
    context: *mut c_void,
) -> *mut pg_sys::Node {
    let Some(n) = node.as_ref() else {
        return node;
    };
    let substitution = &mut *context.cast::<Substitution>();
    match n.type_ {
        NodeTag::T_Param
            if (*node.cast::<pg_sys::Param>()).paramkind == pg_sys::ParamKind::PARAM_EXTERN =>
        {
            let i = (*node.cast::<pg_sys::Param>()).paramid as usize - 1;
            let e = pg_sys::copyObjectImpl(substitution.elements[i].cast()).cast();
            if substitution.depth > 0 {
                pg_sys::IncrementVarSublevelsUp(e, substitution.depth as c_int, 0);
            }
            substitution.sublinks |= pg_sys::checkExprHasSubLink(e);
            e
        }
        NodeTag::T_Query => {
            let outer = std::mem::replace(&mut substitution.sublinks, false);
            substitution.depth += 1;
            let query = pg_sys::query_tree_mutator_impl(node.cast(), Some(substitute), context, 0)
                .cast::<pg_sys::Query>();
            substitution.depth -= 1;
            if substitution.sublinks {
                (*query).hasSubLinks = true;
            }
            substitution.sublinks = outer;
            query.cast()
        }
        _ => pg_sys::expression_tree_mutator_impl(node, Some(substitute), context),
    }
}

/// The target list expressions of `sql`, a SELECT with parameters of `types`.
unsafe fn parse_select(sql: &str, types: &[Oid]) -> Vec<*mut pg_sys::Node> {
    PgList::<pg_sys::TargetEntry>::from_pg((*parse_query(sql, types)).targetList)
        .iter_ptr()
        .map(|entry| (*entry).expr.cast())
        .collect()
}

/// The analyzed `sql`, a single statement with parameters of `types`.
pub(super) unsafe fn parse_query(sql: &str, types: &[Oid]) -> *mut pg_sys::Query {
    let sql = pg_sys::pstrdup(CString::new(sql).expect("no NUL in SQL").as_ptr());
    let raw = PgList::<pg_sys::RawStmt>::from_pg(pg_sys::pg_parse_query(sql))
        .get_ptr(0)
        .expect("one statement");
    pg_sys::parse_analyze_fixedparams(raw, sql, types.as_ptr(), types.len() as c_int, null_mut())
}

/// The AND of `quals`, which are not empty.
pub(super) unsafe fn make_and(
    quals: impl IntoIterator<Item = *mut pg_sys::Node>,
) -> *mut pg_sys::Node {
    let quals = quals
        .into_iter()
        .fold(null_mut(), |list, qual| pg_sys::lappend(list, qual.cast()));
    pg_sys::make_ands_explicit(quals).cast()
}

/// The quals that `quals` is the AND of, not looking into `leaves`.
pub(super) unsafe fn conjuncts(
    quals: *mut pg_sys::Node,
    leaves: &[*mut pg_sys::Node],
) -> Vec<*mut pg_sys::Node> {
    if !leaves.contains(&quals)
        && is_node(quals, NodeTag::T_BoolExpr)
        && (*quals.cast::<pg_sys::BoolExpr>()).boolop == pg_sys::BoolExprType::AND_EXPR
    {
        PgList::<pg_sys::Node>::from_pg((*quals.cast::<pg_sys::BoolExpr>()).args)
            .iter_ptr()
            .flat_map(|arg| conjuncts(arg, leaves))
            .collect()
    } else {
        vec![quals]
    }
}
