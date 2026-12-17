//! casbin-rs's matcher syntax tree (a rhai expression) translated into SQL over
//! one rule row `p`, combined over the p rules by the policy effect.

mod candidates;
mod exceptions;
mod or_expansion;

use crate::EXTSCHEMA;
use crate::model::{Effect, Field, Key, Matcher, Model, Token};
use crate::pg::Quote;
use crate::roles::ClosureRows;
pub use candidates::CandidateQueries;
pub use exceptions::ExceptionQueries;
use itertools::Itertools;
use or_expansion::RuleScan;
use pgrx::prelude::*;
use rhai::{Engine, Expr, FnCallExpr, Stmt};
use std::ops;

/// A leaf of a matcher that names one value: the bound request field `R(i)` (`r.obj` with
/// `r = sub, obj, act` is `R(1)`, SQL parameter `$2`), the rule field `P(i)` (`p.obj` is `P(1)`,
/// column `p.v1`), or a string literal.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Operand<'expr> {
    R(usize),
    P(usize),
    Literal(&'expr str),
}

/// A parsed matcher, which derefs to its single expression.
pub struct Parsed(rhai::AST);

impl ops::Deref for Parsed {
    type Target = Expr;

    fn deref(&self) -> &Expr {
        match self.0.statements() {
            [Stmt::Expr(e)] => e,
            _ => unreachable!("parse keeps single expressions"),
        }
    }
}

/// Parses an escaped matcher (`r.sub` already rewritten to `r_sub`) the way casbin-rs does.
pub fn parse(matcher: &str) -> Result<Parsed, Error> {
    if matcher.contains("eval(") {
        return Err(Error::Eval);
    }
    let ast = Engine::new_raw().compile_expression(matcher)?;
    match ast.statements() {
        [Stmt::Expr(_)] => Ok(Parsed(ast)),
        _ => Err(Error::NotSingleExpression),
    }
}

/// `root` and every expression in it, parents before children.
pub fn walk(root: &Expr) -> impl Iterator<Item = &Expr> {
    let mut stack = vec![root];
    std::iter::from_fn(move || {
        let e = stack.pop()?;
        match e {
            Expr::And(terms, _) | Expr::Or(terms, _) => stack.extend(terms.iter().rev()),
            Expr::Array(items, _) => stack.extend(items.iter().rev()),
            Expr::FnCall(call, _) => stack.extend(call.args.iter().rev()),
            _ => {}
        }
        Some(e)
    })
}

/// The escaped names of the variables in `root`, in order.
pub fn variables(root: &Expr) -> impl Iterator<Item = &str> {
    walk(root).filter_map(|e| match e {
        Expr::Variable(v, _, _) => Some(v.1.as_str()),
        _ => None,
    })
}

/// The terms of `e`'s top-level `&&`s; `e` itself if it is not one.
pub fn conjuncts(e: &Expr) -> impl Iterator<Item = &Expr> {
    let mut stack = vec![e];
    std::iter::from_fn(move || {
        loop {
            match stack.pop()? {
                Expr::And(terms, _) => stack.extend(terms.iter().rev()),
                e => return Some(e),
            }
        }
    })
}

/// `left == right` written with the `==` operator.
pub fn equality(e: &Expr) -> Option<(&Expr, &Expr)> {
    match e {
        Expr::FnCall(call, _)
            if call.op_token.is_some() && call.name == "==" && call.args.len() == 2 =>
        {
            Some((&call.args[0], &call.args[1]))
        }
        _ => None,
    }
}

/// `keyMatch(key, pattern)`: its key and pattern.
pub fn key_match_call(e: &Expr) -> Option<(&Expr, &Expr)> {
    match e {
        Expr::FnCall(call, _) if call.op_token.is_none() && call.name == "keyMatch" => {
            call.args.iter().collect_tuple()
        }
        _ => None,
    }
}

/// Why a matcher cannot be translated to SQL.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("matcher function eval() is not supported")]
    Eval,
    #[error("cannot parse matcher: {0}")]
    Parse(#[from] rhai::ParseError),
    #[error("matcher must be a single expression")]
    NotSingleExpression,
    #[error("unknown identifier {0} in matcher")]
    UnknownIdentifier(String),
    #[error("attribute access in matcher (ABAC) is not supported")]
    AttributeAccess,
    #[error("matcher expression {0} is not supported")]
    UnsupportedExpression(String),
    #[error("matcher operator {0} is not supported")]
    UnsupportedOperator(String),
    #[error("matcher function {0}() is not supported")]
    UnsupportedFunction(String),
    #[error("`in` is only supported with an array literal")]
    InWithoutArray,
    #[error("{role}() takes {arity} arguments, got {got}")]
    RoleArity {
        role: String,
        arity: usize,
        got: usize,
    },
    #[error("expected a {want:?} expression in matcher, found {found:?}")]
    TypeMismatch { want: SqlType, found: SqlType },
    #[error("cannot compare {0:?} with {1:?} in matcher")]
    IncomparableTypes(SqlType, SqlType),
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum SqlType {
    Bool,
    Text,
    Int,
}

/// A deparsed SQL expression and its type.
struct Sql {
    sql: String,
    sql_type: SqlType,
}

impl Sql {
    fn new(sql: String, sql_type: SqlType) -> Sql {
        Sql { sql, sql_type }
    }

    fn into_bool(self) -> Result<String, Error> {
        self.into_type(SqlType::Bool)
    }

    fn into_text(self) -> Result<String, Error> {
        self.into_type(SqlType::Text)
    }

    fn into_type(self, want: SqlType) -> Result<String, Error> {
        if self.sql_type != want {
            return Err(Error::TypeMismatch {
                want,
                found: self.sql_type,
            });
        }
        Ok(self.sql)
    }
}

/// Matcher syntax that deparses to SQL over one rule row `p`, with request fields bound to $1..$n.
trait Deparse {
    fn deparse(&self, bound: &Bound) -> Result<Sql, Error>;
}

/// Fields by position, of the first 64; others are never in it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FieldSet(u64);

impl FieldSet {
    pub const ALL: Self = Self(u64::MAX);

    pub fn iter(self) -> impl Iterator<Item = usize> {
        (0..u64::BITS as usize).filter(move |&i| self.contains(i))
    }

    /// The set without field `i`.
    pub fn remove(self, i: usize) -> Self {
        Self(self.0 & !Self::bit(i))
    }

    pub fn contains(self, i: usize) -> bool {
        self.0 & Self::bit(i) != 0
    }

    /// Field `i` alone, or no field if `i` is out of range.
    fn bit(i: usize) -> u64 {
        u32::try_from(i)
            .ok()
            .and_then(|i| 1u64.checked_shl(i))
            .unwrap_or(0)
    }
}

impl FromIterator<usize> for FieldSet {
    fn from_iter<I: IntoIterator<Item = usize>>(fields: I) -> Self {
        Self(fields.into_iter().fold(0, |bits, i| bits | Self::bit(i)))
    }
}

/// A model with the r and p definitions whose fields a matcher reads.
pub(crate) struct Bound<'model> {
    pub model: &'model Model,
    pub r: Option<Key<'r'>>,
    pub p: Option<Key<'p'>>,
}

impl Bound<'_> {
    /// Resolves `e` to the request field, rule field or literal it names, if any.
    pub(crate) fn resolve<'expr>(&self, e: &'expr Expr) -> Option<Operand<'expr>> {
        match e {
            Expr::StringConstant(s, _) => Some(Operand::Literal(s.as_str())),
            Expr::Variable(v, _, _) => match self.model.token(v.1.as_str())? {
                Token::R(r, j) if Some(r) == self.r => Some(Operand::R(j.into())),
                Token::P(p, j) if Some(p) == self.p => Some(Operand::P(j.into())),
                _ => None,
            },
            _ => None,
        }
    }

    /// Recognizes a group of `||` conditions that can be transformed to `= any(...)`. For example,
    /// `p.x == a || p.x == b || c == p.x` can be transformed to `p.x = any(array[a, b, c])` when
    /// every disjunct compares the same rule field with a request field or string literal.
    /// Returns the rule field and the values.
    pub(crate) fn any_of<'expr>(
        &self,
        disjuncts: &'expr [Expr],
    ) -> Option<(Operand<'expr>, impl Iterator<Item = Operand<'expr>>)> {
        let pairs = disjuncts
            .iter()
            .map(|disjunct| {
                let (l, r) = equality(disjunct)?;
                match (self.resolve(l)?, self.resolve(r)?) {
                    (p @ Operand::P(_), v @ (Operand::R(_) | Operand::Literal(_)))
                    | (v @ (Operand::R(_) | Operand::Literal(_)), p @ Operand::P(_)) => {
                        Some((p, v))
                    }
                    _ => None,
                }
            })
            .collect::<Option<Vec<_>>>()?;
        let column = pairs.iter().map(|&(p, _)| p).all_equal_value().ok()?;
        Some((column, pairs.into_iter().map(|(_, v)| v)))
    }

    /// A role call `g(a, b)` or `g(a, b, dom)` comparing request field `R(i)` with rule field
    /// `P(j)`, in either order: the call, its role definition, `i` and `j`.
    pub(crate) fn role_join<'expr>(
        &self,
        e: &'expr Expr,
    ) -> Option<(&'expr FnCallExpr, Key<'g'>, usize, usize)> {
        let Expr::FnCall(call, _) = e else {
            return None;
        };
        let g = call.name.parse().ok()?;
        let arity = self.model.role(g)?.fields().len();
        if call.op_token.is_some() || call.args.len() != arity {
            return None;
        }
        match (self.resolve(&call.args[0])?, self.resolve(&call.args[1])?) {
            (Operand::R(i), Operand::P(j)) | (Operand::P(j), Operand::R(i)) => {
                Some((call, g, i, j))
            }
            _ => None,
        }
    }

    /// The closure rows of role call `call` of role definition `g` (see `Model::closure_rows`),
    /// without the condition on argument `omit` (0 for the member, 1 for the role), if given.
    pub(crate) fn closure_rows(
        &self,
        call: &FnCallExpr,
        g: Key<'g'>,
        alias: &str,
        omit: Option<usize>,
    ) -> Result<ClosureRows, Error> {
        let arg = |i: usize| {
            (omit != Some(i) && i < call.args.len())
                .then(|| call.args[i].deparse(self).and_then(Sql::into_text))
                .transpose()
        };
        let (member, role, dom) = (arg(0)?, arg(1)?, arg(2)?);
        Ok(self
            .model
            .closure_rows(g, alias, member.as_deref(), role.as_deref(), dom.as_deref()))
    }

    /// Whether `e` reads request field `R(i)`.
    fn reads(&self, e: &Expr, i: usize) -> bool {
        walk(e).any(|x| self.resolve(x) == Some(Operand::R(i)))
    }
}

/// The most disjuncts a matcher's disjunctive normal form is taken to.
const MAX_DISJUNCTS: usize = 16;

impl Deparse for Operand<'_> {
    fn deparse(&self, _: &Bound) -> Result<Sql, Error> {
        let sql = match self {
            Operand::R(i) => format!("${param}", param = i + 1),
            Operand::P(i) => format!("p.v{i}"),
            Operand::Literal(s) => s.quote_literal(),
        };
        Ok(Sql::new(sql, SqlType::Text))
    }
}

impl Deparse for Expr {
    fn deparse(&self, bound: &Bound) -> Result<Sql, Error> {
        match self {
            Expr::Or(terms, _) if let Some((column, values)) = bound.any_of(terms) => {
                let values = values
                    .map(|v| v.deparse(bound).and_then(Sql::into_text))
                    .collect::<Result<Vec<_>, _>>()?;
                let column = column.deparse(bound)?.into_text()?;
                Ok(Sql::new(
                    format!(
                        "({column} = any(array[{values}]::text[]))",
                        values = values.join(", ")
                    ),
                    SqlType::Bool,
                ))
            }
            Expr::And(terms, _) | Expr::Or(terms, _) => {
                let op = if matches!(self, Expr::And(..)) {
                    " and "
                } else {
                    " or "
                };
                let parts = terms
                    .iter()
                    .map(|x| x.deparse(bound).and_then(Sql::into_bool))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Sql::new(
                    format!("({parts})", parts = parts.join(op)),
                    SqlType::Bool,
                ))
            }
            Expr::BoolConstant(b, _) => Ok(Sql::new(b.to_string(), SqlType::Bool)),
            Expr::IntegerConstant(i, _) => Ok(Sql::new(i.to_string(), SqlType::Int)),
            Expr::StringConstant(s, _) => Ok(Sql::new(s.quote_literal(), SqlType::Text)),
            Expr::Variable(v, _, _) => match bound.resolve(self) {
                Some(o) => o.deparse(bound),
                None => Err(Error::UnknownIdentifier(v.1.to_unescaped())),
            },
            Expr::FnCall(call, _) => call.deparse(bound),
            Expr::Dot(..) => Err(Error::AttributeAccess),
            other => Err(Error::UnsupportedExpression(format!("{other:?}"))),
        }
    }
}

impl Deparse for FnCallExpr {
    fn deparse(&self, bound: &Bound) -> Result<Sql, Error> {
        let (name, args) = (self.name.as_str(), &self.args[..]);
        let text_arg = |i: usize| args[i].deparse(bound).and_then(Sql::into_text);

        // unary, binary ops
        if self.op_token.is_some() {
            return match (name, args.len()) {
                ("!", 1) => Ok(Sql::new(
                    format!("(not {arg})", arg = args[0].deparse(bound)?.into_bool()?),
                    SqlType::Bool,
                )),
                (op, 2) if let Some(&(sql_op, ordered)) = COMPARISONS.get(op) => {
                    let (left, right) = (args[0].deparse(bound)?, args[1].deparse(bound)?);
                    if left.sql_type != right.sql_type {
                        return Err(Error::IncomparableTypes(left.sql_type, right.sql_type));
                    }
                    let collate = if left.sql_type == SqlType::Text && ordered {
                        " collate \"C\""
                    } else {
                        ""
                    };
                    Ok(Sql::new(
                        format!(
                            "({left}{collate} {sql_op} {right})",
                            left = left.sql,
                            right = right.sql
                        ),
                        SqlType::Bool,
                    ))
                }
                _ => Err(Error::UnsupportedOperator(name.to_owned())),
            };
        }

        // g(member, role) through the role closure
        if let Ok(g) = name.parse()
            && let Some(arity) = bound
                .model
                .role(g)
                .map(|definition| definition.fields().len())
        {
            if args.len() != arity {
                return Err(Error::RoleArity {
                    role: name.to_owned(),
                    arity,
                    got: args.len(),
                });
            }
            let (member, role) = (text_arg(0)?, text_arg(1)?);
            let rule_bound =
                |a: &Expr| !matches!(bound.resolve(a), Some(Operand::R(_) | Operand::Literal(_)));
            // With the request side fixed, the rule column takes one of a few values: as an array,
            // they probe the rule indexes, where an IN join could scan every rule of the other fields.
            let sql = match (rule_bound(&args[0]), rule_bound(&args[1])) {
                (false, true) => {
                    let rows = bound.closure_rows(self, g, "c", Some(1))?;
                    format!(
                        "({role} = any (array(select {member} union all select {roles} from {from} where {conditions})))",
                        roles = rows.role,
                        from = rows.from_clause,
                        conditions = rows.where_clause
                    )
                }
                (true, false) => {
                    let rows = bound.closure_rows(self, g, "c", Some(0))?;
                    format!(
                        "({member} = any (array(select {role} union all select {members} from {from} where {conditions})))",
                        members = rows.member,
                        from = rows.from_clause,
                        conditions = rows.where_clause
                    )
                }
                _ => {
                    let rows = bound.closure_rows(self, g, "c", None)?;
                    format!(
                        "({member} = {role} or exists (select 1 from {from} where {conditions}))",
                        from = rows.from_clause,
                        conditions = rows.where_clause
                    )
                }
            };
            return Ok(Sql::new(sql, SqlType::Bool));
        }

        // Other built-in functions
        match (name, args.len()) {
            // rhai parses `x in [a, b, ...]` as `contains([a, b, ...], x)`
            ("contains", 2) => match &args[0] {
                Expr::Array(items, _) => {
                    let x = text_arg(1)?;
                    let items = items
                        .iter()
                        .map(|i| i.deparse(bound).and_then(Sql::into_text))
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(Sql::new(
                        format!(
                            "({x} = any(array[{items}]::text[]))",
                            items = items.join(", ")
                        ),
                        SqlType::Bool,
                    ))
                }
                _ => Err(Error::InWithoutArray),
            },
            // `keyMatch(key, pattern)`: a `*` in pattern matches the rest of key
            ("keyMatch", 2) => {
                let KeyMatch {
                    exact,
                    has_wildcard,
                    prefixed,
                } = KeyMatch::try_new(bound, &args[0], &args[1])?;
                Ok(Sql::new(
                    format!("({exact} or ({has_wildcard} and {prefixed}))"),
                    SqlType::Bool,
                ))
            }
            (builtin, 2) if let Some(function) = BUILTINS.get(builtin) => Ok(Sql::new(
                format!(
                    "{EXTSCHEMA}.{function}({key}, {pattern})",
                    key = text_arg(0)?,
                    pattern = text_arg(1)?
                ),
                SqlType::Bool,
            )),
            _ => Err(Error::UnsupportedFunction(name.to_owned())),
        }
    }
}

/// `keyMatch(key, pattern)` in parts: the pattern is the key, or it has a `*` and the key starts
/// with what is before it.
struct KeyMatch {
    exact: String,
    has_wildcard: String,
    prefixed: String,
}

impl KeyMatch {
    fn try_new(bound: &Bound, key: &Expr, pattern: &Expr) -> Result<Self, Error> {
        let key = key.deparse(bound)?.into_text()?;
        let pattern = pattern.deparse(bound)?.into_text()?;
        Ok(KeyMatch {
            exact: format!("{key} = {pattern}"),
            has_wildcard: format!("strpos({pattern}, '*') > 0"),
            prefixed: format!("starts_with({key}, left({pattern}, strpos({pattern}, '*') - 1))"),
        })
    }
}

/// Comparison operators: their SQL, and whether they order, which compares text by byte as Go
/// does.
static COMPARISONS: phf::Map<&str, (&str, bool)> = phf::phf_map! {
    "==" => ("=", false),
    "!=" => ("<>", false),
    "<" => ("<", true),
    "<=" => ("<=", true),
    ">" => (">", true),
    ">=" => (">=", true),
};

/// Built-ins without a native SQL form, which call casbin-rs through their SQL function (see
/// `builtins!`).
static BUILTINS: phf::Map<&str, &str> = phf::phf_map! {
    "keyMatch2" => "key_match2",
    "keyMatch3" => "key_match3",
    "keyMatch4" => "key_match4",
    "keyMatch5" => "key_match5",
    "regexMatch" => "regex_match",
    "globMatch" => "glob_match",
    "ipMatch" => "ip_match",
};

/// Defines a SQL function per Casbin built-in, evaluated by casbin-rs's function of the same
/// name. Matchers translate keyMatch to SQL instead, so it can use indexes. Stable rather than
/// immutable: the planner would otherwise evaluate them on the empty rule of a decision query, whose ''
/// fields some reject, though that rule is only read when there are no rules.
macro_rules! builtins {
    ($($function:ident),* $(,)?) => {$(
        #[doc = concat!("casbin-rs's `", stringify!($function), "(key, pattern)`.")]
        #[pg_extern(stable, parallel_safe)]
        fn $function(key: &str, pattern: &str) -> bool {
            casbin::function_map::$function(key, pattern)
        }
    )*};
}

builtins!(
    key_match,
    key_match2,
    key_match3,
    key_match4,
    key_match5,
    regex_match,
    glob_match,
    ip_match,
);

/// Undoes casbin-rs's `r.x` -> `r_x` rewriting, for error messages and config text.
pub trait Unescape {
    fn to_unescaped(&self) -> String;
}

impl Unescape for str {
    fn to_unescaped(&self) -> String {
        let mut out = String::with_capacity(self.len());
        let mut after_identifier = false;
        let mut chars = self.chars().peekable();
        while let Some(c) = chars.next() {
            out.push(c);
            if !after_identifier && (c == 'r' || c == 'p') {
                while let Some(d) = chars.next_if(char::is_ascii_digit) {
                    out.push(d);
                }
                if chars.next_if_eq(&'_').is_some() {
                    out.push('.');
                }
            }
            after_identifier = c.is_ascii_alphanumeric() || c == '_';
        }
        out
    }
}

impl Model {
    /// The rules of policy definition `rules` as FROM item `p`(id, v0, v1, ...), its fields by
    /// position. Without rules, casbin-go evaluates the matcher once against an empty rule, as it
    /// does when there are no rules: a single all-empty allow rule.
    fn rules_from_item(&self, rules: Option<Key<'p'>>) -> String {
        let Some(rules) = rules else {
            return "(select null::bigint) p(id)".into();
        };
        let policy = &self.policies[rules];
        let empty = policy
            .iter()
            .map(|f| match f {
                Field::Eft => "'allow'",
                _ => "''",
            })
            .join(", ");
        let columns = self
            .field_columns(rules)
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{c} as v{i}"))
            .join(", ");
        let p = self.rule_table(rules);
        format!(
            "(select id, {columns} from {p} union all select null, {empty} where not exists (select 1 from {p})) p"
        )
    }

    /// Column `p.vN` of `field`, found by name, in the rules of policy definition `rules`.
    fn rule_column(&self, rules: Option<Key<'p'>>, field: &Field) -> Option<String> {
        let i = self.policies[rules?].iter().position(|f| f == field)?;
        Some(format!("p.v{i}"))
    }

    /// The model with the definitions matcher `m` reads.
    pub(crate) fn bound(&self, m: &Matcher) -> Bound<'_> {
        Bound {
            model: self,
            r: m.r,
            p: m.p,
        }
    }

    /// `select <decision>` of matcher `m` and `effect` for request fields $1..$n, over the rules of
    /// policy definition `rules` (see `Matcher::rules`): what pgcasbin.enforce() runs, and what
    /// the planner hook inlines in its place as a subquery correlated with the enclosing query by
    /// the request fields in `correlated`, those reading its columns.
    pub(crate) fn compile_decision_query(
        &self,
        m: &Matcher,
        effect: Effect,
        rules: Option<Key<'p'>>,
        correlated: FieldSet,
    ) -> Result<String, Error> {
        let fields = rules.map_or(0, |p| self.policies[p].len());
        let (joins, scans) =
            self.bound(m)
                .rule_scans(&m.root, &self.rules_from_item(rules), fields, correlated)?;
        Ok(format!(
            "select {decision}",
            decision = self.decision(effect, rules, &joins, &scans)
        ))
    }

    /// How a priority `effect` orders rules `p` of policy definition `rules`, the first deciding:
    /// ` left join <subject levels> l ..`, if it reads them, and the ORDER BY list.
    fn priority_order(&self, effect: Effect, rules: Option<Key<'p'>>) -> (String, String) {
        let subject_priority = effect == Effect::SubjectPriority;
        let level_join = if subject_priority {
            format!(
                " left join {subject_levels} l on {level_dom} = {policy_dom} and l.name = p.v0",
                subject_levels = self.subject_level_table(),
                level_dom = self.dom_column(Key::default(), "l"),
                policy_dom = self
                    .rule_column(rules, &Field::Dom)
                    .unwrap_or_else(|| "''".into()),
            )
        } else {
            String::new()
        };
        let order = self
            .rule_column(rules, &Field::Priority)
            .map(|priority| format!("nullif({priority}, '')::int nulls last"))
            .into_iter()
            .chain(subject_priority.then(|| "coalesce(l.level, 0) desc".into()))
            .chain(["p.id".into()])
            .join(", ");
        (level_join, order)
    }

    /// `select key from ..`: the keys, values of request field `field` in FROM item `keys(key)`,
    /// that matcher `m` allows with `effect` over the rules of policy definition `rules`, given
    /// the field as its parameter and the others as theirs. It is `compile_decision_query`
    /// unnested: the keys join the rules each disjunct matches, and a key's first rule decides.
    /// None unless the effect is by priority, or if no join serves the matcher (see
    /// `Bound::keyed_rule_scans`).
    pub(crate) fn compile_unnested_decision_query(
        &self,
        m: &Matcher,
        effect: Effect,
        rules: Option<Key<'p'>>,
        field: usize,
    ) -> Result<Option<String>, Error> {
        let Some(eft) = self.rule_column(rules, &Field::Eft) else {
            return Ok(None);
        };
        if !matches!(effect, Effect::Priority | Effect::SubjectPriority) {
            return Ok(None);
        }
        let Some(scans) = self.bound(m).keyed_rule_scans(&m.root, field)? else {
            return Ok(None);
        };
        let rules_from_item = self.rules_from_item(rules);
        let (level_join, order) = self.priority_order(effect, rules);
        let matching_rules = scans
            .iter()
            .map(|scan| {
                let where_clause = &scan.where_clause;
                if scan.reads_key {
                    format!(
                        "select keys.key, p.* from keys, {rules_from_item}{joins} where {where_clause}",
                        joins = scan.joins
                    )
                } else {
                    // The same rules match every key, of which the first alone can decide.
                    format!(
                        "select keys.key, p.* from keys, (select p.* from {rules_from_item}{level_join} \
                         where {eft} in ('allow', 'deny') and {where_clause} order by {order} limit 1) p"
                    )
                }
            })
            .join(" union all ");
        Ok(Some(format!(
            "select key from (select distinct on (p.key collate \"C\") p.key, {eft} as eft \
             from ({matching_rules}) p{level_join} where {eft} in ('allow', 'deny') \
             order by p.key collate \"C\", {order}) decided where eft = 'allow'"
        )))
    }

    /// The decision of `effect` over the rules of policy definition `rules` that `scans` match,
    /// each joining the closures of `joins`.
    fn decision(
        &self,
        effect: Effect,
        rules: Option<Key<'p'>>,
        joins: &str,
        scans: &[RuleScan],
    ) -> String {
        let column = |field: Field| self.rule_column(rules, &field);
        let exists_matching = |eft_value: &str| {
            let eft_condition = column(Field::Eft).map_or_else(String::new, |eft_column| {
                format!(
                    "{eft_column} = {eft_value} and ",
                    eft_value = eft_value.quote_literal()
                )
            });
            let exists = scans
                .iter()
                .map(|scan| {
                    format!(
                        "exists (select 1 from {rules}{joins} where {eft_condition}{where_clause})",
                        rules = scan.rules,
                        where_clause = scan.where_clause
                    )
                })
                .join(" or ");
            match scans.len() {
                1 => exists,
                _ => format!("({exists})"),
            }
        };
        match (effect, column(Field::Eft)) {
            (Effect::DenyOverride, Some(_)) => {
                format!("not {denied}", denied = exists_matching("deny"))
            }
            (Effect::DenyOverride, None) => "true".into(),
            (Effect::AllowAndNotDeny, Some(_)) => {
                format!(
                    "{allowed} and not {denied}",
                    allowed = exists_matching("allow"),
                    denied = exists_matching("deny")
                )
            }
            (Effect::Priority | Effect::SubjectPriority, Some(eft)) => {
                let (level_join, order) = self.priority_order(effect, rules);
                // The first of the matching rules: those of the one scan, or the union of several.
                let (rules, joins, matching_condition) = match scans {
                    [scan] => (
                        scan.rules.clone(),
                        joins,
                        format!(" and {where_clause}", where_clause = scan.where_clause),
                    ),
                    scans => {
                        let matching_rules = scans
                            .iter()
                            .map(|scan| {
                                format!(
                                    "select p.* from {rules}{joins} where {where_clause}",
                                    rules = scan.rules,
                                    where_clause = scan.where_clause
                                )
                            })
                            .join(" union all ");
                        (format!("({matching_rules}) p"), "", String::new())
                    }
                };
                format!(
                    "coalesce((select {eft} = 'allow' from {rules}{level_join}{joins} \
                     where {eft} in ('allow', 'deny'){matching_condition} order by {order} limit 1), false)"
                )
            }
            _ => exists_matching("allow"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Unescape;

    #[test]
    fn unescapes_casbin_identifiers() {
        assert_eq!(
            "|| r_sub == \"root\" && p2_eft".to_unescaped(),
            "|| r.sub == \"root\" && p2.eft"
        );
        assert_eq!(
            "priority(p_eft) || deny_x".to_unescaped(),
            "priority(p.eft) || deny_x"
        );
    }
}
