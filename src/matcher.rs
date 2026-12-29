//! casbin-rs's matcher syntax tree (a rhai expression) translated into SQL over
//! one rule row `p`, combined over the p rules by the policy effect.

use crate::EXTSCHEMA;
use crate::model::{Effect, Field, Key, Matcher, Model, Token};
use crate::pg::Quote;
use crate::roles::ClosureRows;
use itertools::Itertools;
use pgrx::prelude::*;
use rhai::{Engine, Expr, FnCallExpr, Stmt};
use std::cell::RefCell;
use std::ops;
use std::rc::Rc;

/// A leaf of a matcher that names one value: the bound request field `R(i)` (`r.obj` with
/// `r = sub, obj, act` is `R(1)`, SQL parameter `$2`), the rule field `P(i)` (`p.obj` is `P(1)`,
/// column `p.obj`), or a string literal.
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

/// `left != right` written with the `!=` operator.
fn inequality(e: &Expr) -> Option<(&Expr, &Expr)> {
    match e {
        Expr::FnCall(call, _)
            if call.op_token.is_some() && call.name == "!=" && call.args.len() == 2 =>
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

    pub fn is_empty(self) -> bool {
        self.0 == 0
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

/// The fields of one set that are not in the other.
impl ops::Sub for FieldSet {
    type Output = Self;

    fn sub(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

impl FromIterator<usize> for FieldSet {
    fn from_iter<I: IntoIterator<Item = usize>>(fields: I) -> Self {
        Self(fields.into_iter().fold(0, |bits, i| bits | Self::bit(i)))
    }
}

/// A check that an allowed query is compiled for.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Check {
    /// The request fields that are its key.
    pub keys: FieldSet,
    /// The request fields that are literals other than ''.
    pub nonempty: FieldSet,
    /// Its place among the checks of its query, which the CTEs of its query are named after.
    pub ordinal: usize,
}

/// A model with the r and p definitions whose fields a matcher reads.
pub(crate) struct Bound<'model> {
    pub model: &'model Model,
    pub r: Option<Key<'r'>>,
    pub p: Option<Key<'p'>>,
    /// The policy definition whose rules `p` is a row of.
    rules: Option<Key<'p'>>,
    /// The request fields read per key: field `i` is column `r_<name>` of FROM item `keys`, where
    /// the others are parameters.
    keys: FieldSet,
    /// Whether `p` is the empty rule, whose fields are literals.
    empty_rule: bool,
    /// The request fields known not to be ''.
    nonempty: FieldSet,
    /// ` left join ..`: the closures of the role calls deparsed that read a key or two rule
    /// fields, each with a row where its call links them.
    closure_joins: RefCell<Vec<String>>,
    /// The aliases of the closures and value sets joined.
    join_aliases: RefCell<Vec<String>>,
}

/// One way a rule matches a key: an inner join of the keys with the rules, or the rules alone
/// where their columns give the key.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
struct Arm {
    /// Conditions on the rules alone.
    rule_conditions: Vec<String>,
    /// The joins with the values a rule field is one of.
    rule_joins: Vec<RuleJoin>,
    /// ` join ..`: the closures of the keys, which the rules join.
    key_closure_joins: Vec<String>,
    /// What the rules are joined on: conditions reading a key.
    conditions: Vec<String>,
    /// ` [left] join ..`: the closures joined with the rules.
    rule_closure_joins: Vec<String>,
    /// Conditions on the closures left joined.
    filters: Vec<String>,
    /// The key fields that `conditions` and `key_closure_joins` equate with a column, and the
    /// column.
    key_columns: Vec<(usize, String)>,
    /// ` join ..`: the closures of `key_columns`, joined with the rules instead of the keys.
    keyless_closure_joins: Vec<String>,
    /// The `conditions` on key fields alone.
    key_filters: Vec<KeyFilter>,
    /// `(i, prefix)`: a condition is that key field `i` starts with `prefix`, read from the rules.
    key_prefixes: Vec<(usize, String)>,
    /// Whether it reads a key other than through `key_columns`, `key_filters` and `key_prefixes`.
    joins_keys: bool,
}

impl Arm {
    fn new_with_condition(condition: String) -> Self {
        Arm {
            conditions: vec![condition],
            ..Arm::default()
        }
    }

    /// The arm both `self` and `other` hold in.
    fn and(&self, other: &Arm) -> Arm {
        let concat = |a: &[String], b: &[String]| [a, b].concat();
        Arm {
            rule_conditions: concat(&self.rule_conditions, &other.rule_conditions),
            rule_joins: [&self.rule_joins[..], &other.rule_joins].concat(),
            key_closure_joins: concat(&self.key_closure_joins, &other.key_closure_joins),
            conditions: concat(&self.conditions, &other.conditions),
            rule_closure_joins: concat(&self.rule_closure_joins, &other.rule_closure_joins),
            filters: concat(&self.filters, &other.filters),
            key_columns: [&self.key_columns[..], &other.key_columns].concat(),
            keyless_closure_joins: concat(
                &self.keyless_closure_joins,
                &other.keyless_closure_joins,
            ),
            key_filters: [&self.key_filters[..], &other.key_filters].concat(),
            key_prefixes: [&self.key_prefixes[..], &other.key_prefixes].concat(),
            joins_keys: self.joins_keys || other.joins_keys,
        }
    }

    /// Whether it reads a key other than through `key_columns`.
    fn needs_keys(&self) -> bool {
        self.joins_keys || !self.key_filters.is_empty() || !self.key_prefixes.is_empty()
    }

    /// Whether the rules alone tell the keys it matches: by the columns naming their fields, or
    /// by the prefix of one.
    fn matches_keys_by_rules(&self) -> bool {
        !self.joins_keys
            && match self.key_prefixes[..] {
                [] => true,
                [_] => self.key_columns.is_empty(),
                _ => false,
            }
    }

    /// The arm of `condition`, an equality that reads a key: of `key_column` if it has one.
    fn new_with_equality(condition: String, key_column: Option<(usize, String)>) -> Self {
        Arm {
            joins_keys: key_column.is_none(),
            key_columns: key_column.into_iter().collect(),
            ..Arm::new_with_condition(condition)
        }
    }
}

/// A join of the rules with the values a rule field is one of.
#[derive(Clone, PartialEq, Eq, Hash)]
enum RuleJoin {
    /// ` join <closure> on ..`: the closure rows that link the field.
    Closure(String),
    /// The values that `values_query` selects as column `name`, joined as `alias` on `column`.
    ValueSet {
        column: String,
        name: String,
        values_query: String,
        alias: String,
    },
}

/// The columns of the derived tables that an arm may join before a set of values.
const DERIVED_TABLE_COLUMNS: [&str; 7] = ["id", "member", "role", "dom", "depth", "path", "anchor"];

impl RuleJoin {
    /// ` join ..`, with the values read from `values_from_item` if given, or else from a
    /// subquery. The values join the rules `using` their column where it is a column, and the
    /// only one of its name among what is joined before: the rules alone if `after_rules`.
    fn to_join_clause(&self, values_from_item: Option<&str>, after_rules: bool) -> String {
        match self {
            RuleJoin::Closure(join_clause) => join_clause.clone(),
            RuleJoin::ValueSet {
                column,
                name,
                values_query,
                alias,
            } => {
                let unquoted = identifier_part(name);
                let is_only_of_its_name = after_rules
                    || !DERIVED_TABLE_COLUMNS.contains(&unquoted.as_str())
                        && !unquoted.starts_with("r_");
                let is_column = unqualified(column) == name;
                match (values_from_item, is_column && is_only_of_its_name) {
                    (Some(values_cte), true) => format!(" join {values_cte} using ({name})"),
                    (None, true) => {
                        format!(" join ({values_query}) {alias}({name}) using ({name})")
                    }
                    (Some(values_cte), false) => {
                        format!(" join {values_cte} {alias} on {column} = {alias}.{name}")
                    }
                    (None, false) => format!(
                        " join ({values_query}) {alias}({name}) on {column} = {alias}.{name}"
                    ),
                }
            }
        }
    }
}

/// What every arm that joins the keys with the rules takes from the rules, which a CTE selects
/// once for all of them.
struct SharedRules {
    cte_name: String,
    conditions: Vec<String>,
    joins: Vec<RuleJoin>,
    /// The effect that all the arms ask the rules to have, if they do.
    eft_value: Option<&'static str>,
    /// `(values_query, cte_name, column)`: the CTE of each set of values that the arms join.
    value_sets: Vec<(String, String, String)>,
}

impl SharedRules {
    /// The rules of `arms`, the nth `check` of a query, whose effect is `eft_value` in all
    /// of them, if given.
    fn new(arms: &[Arm], check: usize, cte_name: String, eft_value: Option<&'static str>) -> Self {
        let in_every_arm = |arm_part: fn(&Arm) -> &[String]| {
            arm_part(&arms[0])
                .iter()
                .filter(|&part| arms.iter().all(|arm| arm_part(arm).contains(part)))
                .cloned()
                .collect_vec()
        };
        let mut value_sets: Vec<(String, String, String)> = vec![];
        for join in arms.iter().flat_map(|arm| &arm.rule_joins) {
            if let RuleJoin::ValueSet {
                name, values_query, ..
            } = join
                && SharedRules::value_set(&value_sets, join).is_none()
            {
                let cte_name = format!("enforce{check}_{name}_set", name = identifier_part(name));
                let same_names = value_sets
                    .iter()
                    .filter(|(_, listed, _)| listed.starts_with(&cte_name))
                    .count();
                value_sets.push((
                    values_query.clone(),
                    if same_names == 0 {
                        cte_name
                    } else {
                        format!("{cte_name}_{n}", n = same_names + 1)
                    },
                    name.clone(),
                ));
            }
        }
        SharedRules {
            cte_name,
            conditions: in_every_arm(|arm| &arm.rule_conditions),
            joins: arms[0]
                .rule_joins
                .iter()
                .filter(|&join| arms.iter().all(|arm| arm.rule_joins.contains(join)))
                .cloned()
                .collect(),
            eft_value,
            value_sets,
        }
    }

    /// The name of the CTE among `value_sets` that holds the values of `join`, if one does.
    fn value_set<'a>(
        value_sets: &'a [(String, String, String)],
        join: &RuleJoin,
    ) -> Option<&'a str> {
        let RuleJoin::ValueSet {
            name, values_query, ..
        } = join
        else {
            return None;
        };
        value_sets
            .iter()
            .find(|(listed, _, listed_name)| listed == values_query && listed_name == name)
            .map(|(_, cte_name, _)| cte_name.as_str())
    }

    /// ` join ..` of `join`, reading its values from their CTE.
    fn to_join_clause(&self, join: &RuleJoin, after_rules: bool) -> String {
        join.to_join_clause(SharedRules::value_set(&self.value_sets, join), after_rules)
    }
}

/// `select r_<name>, .. from ..`: the keys a matcher allows (see
/// `Model::compile_allowed_query`).
#[derive(Clone)]
pub struct AllowedQuery {
    pub sql: Rc<str>,
    /// `, <name> as (..)` for each CTE that `sql` reads beside `keys`, or nothing.
    pub ctes: Rc<str>,
    /// Whether it reads the keys to decide as `keys(r_<name>, ..)`, which then precedes it as
    /// `with keys(r_<name>, ..) as (..) `. Otherwise it returns the keys allowed among all.
    pub reads_keys: bool,
    /// Whether it selects the keys to decide from `keys` itself, which is then the key of each
    /// row instead of each key once.
    pub selects_keys: bool,
    /// Whether the keys it selects are those denied, every other key being allowed.
    pub selects_denied: bool,
    /// The request definition whose fields name the key columns (see `Model::key_name`).
    pub r: Option<Key<'r'>>,
    /// The name of the CTE that holds the keys it allows, where it is one.
    pub allowed_cte_name: Rc<str>,
    /// The same decision as a condition on each key, where the rules alone tell what they match.
    pub row_filter: Option<RowFilter>,
}

/// Whether a check allows a key, as a condition that probes what the rules match instead of
/// deciding the keys of a key domain: the lists of the key fields that the rules allowing name,
/// and of their prefixes. Under an effect that denies, the keys that a rule denying matches are
/// decided among the keys of the rows that the rules allow, read once a rule denies.
#[derive(Clone)]
pub struct RowFilter {
    /// `, <name> as (..)` for each CTE that `condition` reads. Parameters after those of the
    /// fields are, for each field, a text that all its values start with.
    pub ctes: Rc<str>,
    /// The condition, with the key fields as parameters.
    pub condition: Rc<str>,
    /// A condition that reads no key and holds unless `condition` does for none.
    pub any_rule_allows: Rc<str>,
    /// The name of the CTE that its CTEs read the key of each row from, if they do.
    pub row_keys_cte_name: Option<Rc<str>>,
    /// The lists of what the rules that allow match: a key matching none is not allowed.
    pub allow_lists: Vec<AllowList>,
}

/// A CTE of a row filter listing the values of key `fields` that rules allow, as columns named
/// as the key is, or the prefixes of the one field if `by_prefix`. With no field, it has a row
/// where a rule allows every key.
#[derive(Clone)]
pub struct AllowList {
    pub cte_name: Rc<str>,
    pub fields: Vec<usize>,
    pub by_prefix: bool,
}

/// A list of what the rules that allow match through some arms: the key `fields` they name, or
/// the prefixes of the one field if `by_prefix`, for the keys that `key_filters` hold for.
#[derive(PartialEq, Eq)]
struct MatchList {
    key_filters: Vec<KeyFilter>,
    fields: Vec<usize>,
    by_prefix: bool,
}

/// A condition on key fields alone, with the fields as parameters, and as the columns of `keys`.
#[derive(Clone, PartialEq, Eq, Hash)]
struct KeyFilter {
    of_parameters: String,
    of_keys: String,
}

/// Conditions on row `keys` that a `MatchList` has, of the rules that allow or those that deny.
struct RowKeyTests<'a> {
    list: &'a MatchList,
    allow_cte_name: String,
    deny_cte_name: String,
    allowed: String,
    denied: String,
}

/// A value a rule field is asked to be: an expression, and the ` from ..` it reads, if any.
#[derive(Clone, PartialEq, Eq, Hash)]
struct ColumnValue {
    expression: String,
    from_clause: String,
}

impl ColumnValue {
    fn new(expression: String) -> Self {
        ColumnValue {
            expression,
            from_clause: String::new(),
        }
    }
}

/// The alias of the rules of policy definition `rules`, or of the one rule without fields.
fn rule_alias(rules: Option<Key<'p'>>) -> String {
    rules.map_or_else(|| "p".to_owned(), |rules| rules.to_string())
}

/// The alias of the closure of role definition `g`.
fn closure_alias(g: Key<'g'>) -> String {
    format!("{g}_closure")
}

/// Rule column `column`, an `<alias>.<name>`, without its alias.
fn unqualified(column: &str) -> &str {
    column.split_once('.').map_or(column, |(_, name)| name)
}

/// Quoted identifier `name` as part of an identifier.
fn identifier_part(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .join("")
}

/// The most arms a matcher is expanded to; terms beyond stay one condition.
const MAX_ARMS: usize = 16;

/// The value of `field` in the empty rule, which allows.
const fn empty_rule_value(field: &Field) -> &'static str {
    match field {
        Field::Eft => "allow",
        _ => "",
    }
}

/// What is known of a value before the query runs.
enum Known<'expr> {
    Text(&'expr str),
    NonEmpty,
}

impl Bound<'_> {
    /// `name` as the alias of one more join: `<name>_<n>` if it is the nth of that name.
    fn next_join_alias(&self, name: String) -> String {
        let mut aliases = self.join_aliases.borrow_mut();
        aliases.push(name.clone());
        match aliases.iter().filter(|&alias| *alias == name).count() {
            1 => name,
            n => format!("{name}_{n}"),
        }
    }

    /// The alias of one more join of the closure of role definition `g`.
    fn next_closure_alias(&self, g: Key<'g'>) -> String {
        self.next_join_alias(closure_alias(g))
    }

    fn reads_key(&self, e: &Expr) -> bool {
        walk(e).any(|x| matches!(self.resolve(x), Some(Operand::R(i)) if self.keys.contains(i)))
    }

    /// The same model and definitions with every request field a parameter, as each is to a
    /// condition evaluated per row.
    fn with_keys_as_parameters(&self) -> Bound<'_> {
        Bound {
            keys: FieldSet::default(),
            rules: self.rules,
            empty_rule: self.empty_rule,
            nonempty: self.nonempty,
            ..self.model.bound_definitions(self.r, self.p)
        }
    }

    /// ` collate ..` for `e` equated with a rule or closure column: a key takes the collation
    /// of the columns, which their indexes have.
    fn column_collation(&self, e: &Expr) -> &'static str {
        match self.resolve(e) {
            Some(Operand::R(i)) if self.keys.contains(i) => " collate \"default\"",
            _ => "",
        }
    }

    /// `e` as text to equate with a rule or closure column.
    fn equated(&self, e: &Expr) -> Result<String, Error> {
        Ok(format!(
            "{text}{collation}",
            text = e.deparse(self)?.into_text()?,
            collation = self.column_collation(e)
        ))
    }

    fn reads_rule(&self, e: &Expr) -> bool {
        walk(e).any(|x| matches!(self.resolve(x), Some(Operand::P(_))))
    }

    /// The role definition of `call`, if it is a role call that joins its closure: per key, one
    /// that reads a key or several rule fields.
    fn closure_joined(&self, call: &FnCallExpr) -> Option<Key<'g'>> {
        let g = call.name.parse().ok()?;
        let arity = self.model.role(g)?.fields().len();
        let varying = call.args.iter().filter(|arg| !self.is_fixed(arg)).count();
        (call.op_token.is_none()
            && call.args.len() == arity
            && !self.keys.is_empty()
            && (varying > 1 || call.args[2..].iter().any(|arg| !self.is_fixed(arg))))
        .then_some(g)
    }

    /// The key field that `left == right` equates with a rule column, and the column.
    fn key_column(&self, left: &Expr, right: &Expr) -> Option<(usize, String)> {
        match (self.resolve(left)?, self.resolve(right)?) {
            (Operand::R(i), Operand::P(j)) | (Operand::P(j), Operand::R(i))
                if self.keys.contains(i) =>
            {
                Some((i, self.rule_field(j)))
            }
            _ => None,
        }
    }

    /// Whether the closure of `g` links with itself every value of a rule field that `call`
    /// reads (see `Model::reflexive_columns`): the call then holds through the closure where
    /// its member is its role. The decision query does not rely on it.
    fn links_equal_values(&self, call: &FnCallExpr, g: Key<'g'>) -> bool {
        let reflexive_columns = self.model.reflexive_columns(g);
        !self.keys.is_empty()
            && !self.model.is_deep(g)
            && call.args.iter().take(2).any(|arg| {
                matches!(
                    (self.resolve(arg), self.rules),
                    (Some(Operand::P(j)), Some(rules)) if reflexive_columns.contains(&(rules, j))
                )
            })
    }

    /// Column `p.<name>` of the rule field at position `j`, or its literal in the empty rule.
    fn rule_field(&self, j: usize) -> String {
        let rules = self.rules.expect("the rules whose fields a matcher reads");
        if self.empty_rule {
            return empty_rule_value(&self.model.policies[rules][j]).quote_literal();
        }
        format!(
            "{alias}.{column}",
            alias = rule_alias(Some(rules)),
            column = self.model.field_columns(rules)[j]
        )
    }

    fn known<'expr>(&self, e: &'expr Expr) -> Option<Known<'expr>> {
        match (self.resolve(e)?, self.rules) {
            (Operand::Literal(s), _) => Some(Known::Text(s)),
            (Operand::P(j), Some(rules)) if self.empty_rule => Some(Known::Text(empty_rule_value(
                &self.model.policies[rules][j],
            ))),
            (Operand::R(i), _) if self.nonempty.contains(i) => Some(Known::NonEmpty),
            _ => None,
        }
    }

    /// Whether `e` is known to be false of the empty rule, for every key.
    fn never_matches_empty_rule(&self, e: &Expr) -> bool {
        match e {
            _ if !self.empty_rule => false,
            Expr::And(terms, _) => terms.iter().any(|term| self.never_matches_empty_rule(term)),
            Expr::Or(terms, _) => terms.iter().all(|term| self.never_matches_empty_rule(term)),
            _ => equality(e).is_some_and(|(left, right)| self.never_equal(left, right)),
        }
    }

    fn never_equal(&self, left: &Expr, right: &Expr) -> bool {
        match (self.known(left), self.known(right)) {
            (Some(Known::Text(a)), Some(Known::Text(b))) => a != b,
            (Some(Known::Text(text)), Some(Known::NonEmpty))
            | (Some(Known::NonEmpty), Some(Known::Text(text))) => text.is_empty(),
            _ => false,
        }
    }

    /// `e` as one arm: a condition, on the closures its role calls left join if any, or a join
    /// with the values it asks a rule field to be one of.
    fn to_arm(&self, e: &Expr) -> Result<Arm, Error> {
        if let Expr::FnCall(call, _) = e
            && let Ok(g) = call.name.parse()
            && self.links_equal_values(call, g)
            && self.values_of(e)?.is_some()
        {
            let alias = self.next_closure_alias(g);
            let rows = self.closure_rows(call, g, &alias, None)?;
            return Ok(Arm {
                rule_joins: vec![RuleJoin::Closure(format!(
                    " join {closure} on {conditions}",
                    closure = rows.join_item(),
                    conditions = rows.where_clause
                ))],
                ..Arm::default()
            });
        }
        let role_calls = match e {
            Expr::Or(terms, _) if self.any_of(terms).is_none() => &terms[..],
            Expr::FnCall(call, _) if call.op_token.is_none() => std::slice::from_ref(e),
            _ => &[],
        };
        if !self.keys.is_empty()
            && let Some((column, values)) = self.one_of_values(role_calls)?
        {
            let name = match (column, self.rules) {
                (Operand::P(j), Some(rules)) => self.model.field_columns(rules)[j].clone(),
                _ => "value".to_owned(),
            };
            let column = column.deparse(self)?.sql;
            let alias = self.next_join_alias(format!("{name}_set", name = identifier_part(&name)));
            return Ok(Arm {
                rule_joins: vec![RuleJoin::ValueSet {
                    // A column read first names the column of them all, as a literal would
                    // with an alias.
                    values_query: values
                        .iter()
                        .sorted_by_key(|value| value.from_clause.is_empty())
                        .enumerate()
                        .map(
                            |(
                                n,
                                ColumnValue {
                                    expression,
                                    from_clause,
                                },
                            )| {
                                let name = if n == 0 && from_clause.is_empty() {
                                    format!(" as {name}")
                                } else {
                                    String::new()
                                };
                                format!("select {expression}{name}{from_clause}")
                            },
                        )
                        .join(" union "),
                    column,
                    name,
                    alias,
                }],
                ..Arm::default()
            });
        }
        let condition = e.deparse(self)?.into_bool()?;
        let closure_joins = std::mem::take(&mut *self.closure_joins.borrow_mut());
        Ok(if !closure_joins.is_empty() {
            Arm {
                rule_closure_joins: closure_joins,
                filters: vec![condition],
                joins_keys: self.reads_key(e),
                ..Arm::default()
            }
        } else if self.reads_key(e) && !self.reads_rule(e) {
            Arm {
                key_filters: vec![KeyFilter {
                    of_parameters: e.deparse(&self.with_keys_as_parameters())?.into_bool()?,
                    of_keys: condition.clone(),
                }],
                ..Arm::new_with_condition(condition)
            }
        } else if self.reads_key(e) {
            let key_column = equality(e).and_then(|(left, right)| self.key_column(left, right));
            Arm::new_with_equality(condition, key_column)
        } else {
            Arm {
                rule_conditions: vec![condition],
                ..Arm::default()
            }
        })
    }

    /// The arms `e` is the union of: an `||` reading a key holds in the arms of its terms, a
    /// `keyMatch` by name or by pattern, and a role call by name or through its closure, so that
    /// each arm joins the keys with the rules on equalities where the matcher has them. An arm
    /// that never matches the empty rule is none.
    fn to_arms(&self, e: &Expr) -> Result<Vec<Arm>, Error> {
        let arms = match e {
            Expr::And(terms, _) => terms.iter().try_fold(vec![Arm::default()], |arms, term| {
                let term_arms = self.to_arms(term)?;
                let term_arms = if arms.len() * term_arms.len() > MAX_ARMS {
                    vec![self.to_arm(term)?]
                } else {
                    term_arms
                };
                Ok::<_, Error>(
                    arms.iter()
                        .cartesian_product(&term_arms)
                        .map(|(arm, term_arm)| arm.and(term_arm))
                        .collect(),
                )
            })?,
            Expr::Or(terms, _) if self.reads_key(e) => terms
                .iter()
                .map(|term| self.to_arms(term))
                .flatten_ok()
                .try_collect()?,
            _ if let Some((key, pattern)) = key_match_call(e)
                && self.reads_key(e) =>
            {
                let KeyMatch {
                    exact,
                    has_wildcard,
                    prefix,
                    prefixed,
                } = KeyMatch::try_new(self, key, pattern)?;
                let by_name = (!(self.empty_rule && self.never_equal(key, pattern)))
                    .then(|| Arm::new_with_equality(exact, self.key_column(key, pattern)));
                let no_wildcard =
                    matches!(self.known(pattern), Some(Known::Text(text)) if !text.contains('*'));
                let by_pattern = (!(self.empty_rule && no_wildcard)).then(|| {
                    if self.reads_key(pattern) {
                        return Arm {
                            conditions: vec![has_wildcard, prefixed],
                            joins_keys: true,
                            ..Arm::default()
                        };
                    }
                    let key_prefix = match self.resolve(key) {
                        Some(Operand::R(i)) => Some((i, prefix)),
                        _ => None,
                    };
                    Arm {
                        rule_conditions: vec![has_wildcard],
                        conditions: vec![prefixed],
                        joins_keys: key_prefix.is_none(),
                        key_prefixes: key_prefix.into_iter().collect(),
                        ..Arm::default()
                    }
                });
                by_name.into_iter().chain(by_pattern).collect()
            }
            Expr::FnCall(call, _) if let Some(g) = self.closure_joined(call) => {
                let (member, role) = (self.equated(&call.args[0])?, self.equated(&call.args[1])?);
                let alias = self.next_closure_alias(g);
                let reads_key = |args: &[Expr]| args.iter().any(|arg| self.reads_key(arg));
                let reads_rule = |args: &[Expr]| args.iter().any(|arg| self.reads_rule(arg));
                // The closure of a key is joined before the rules, which join its roles.
                let of_key = !reads_rule(&call.args[..1])
                    && !reads_rule(&call.args[2..])
                    && !self.model.is_deep(g);
                let rows = self.closure_rows(call, g, &alias, of_key.then_some(1))?;
                let closure_join = format!(
                    " join {closure} on {conditions}",
                    closure = rows.join_item(),
                    conditions = rows.where_clause
                );
                let through_closure = if of_key {
                    let link = format!("{linked} = {role}", linked = rows.role);
                    let keyed = Arm {
                        key_closure_joins: vec![closure_join],
                        conditions: vec![link],
                        joins_keys: true,
                        ..Arm::default()
                    };
                    // Without the keys, the closure joins the rules and gives the members.
                    match self.resolve(&call.args[0]) {
                        Some(Operand::R(i))
                            if self.keys.contains(i) && !reads_key(&call.args[1..]) =>
                        {
                            let rows = self.closure_rows(call, g, &alias, Some(0))?;
                            Arm {
                                keyless_closure_joins: vec![format!(
                                    " join {closure} on {conditions}",
                                    closure = rows.join_item(),
                                    conditions = rows.where_clause
                                )],
                                key_columns: vec![(i, rows.member)],
                                joins_keys: false,
                                ..keyed
                            }
                        }
                        _ => keyed,
                    }
                } else {
                    Arm {
                        rule_closure_joins: vec![closure_join],
                        joins_keys: reads_key(&call.args),
                        ..Arm::default()
                    }
                };
                if self.links_equal_values(call, g) {
                    return Ok(vec![through_closure]);
                }
                let equal = format!("{member} = {role}");
                vec![
                    if reads_key(&call.args[..2]) {
                        Arm::new_with_equality(equal, self.key_column(&call.args[0], &call.args[1]))
                    } else {
                        Arm {
                            rule_conditions: vec![equal],
                            ..Arm::default()
                        }
                    },
                    through_closure,
                ]
            }
            _ if self.never_matches_empty_rule(e) => vec![],
            // An inequality of values known to differ holds for every rule and key.
            _ if inequality(e).is_some_and(|(left, right)| self.never_equal(left, right)) => {
                vec![Arm::default()]
            }
            _ => vec![self.to_arm(e)?],
        };
        Ok(arms.into_iter().unique().collect())
    }

    /// Whether `e` is the same for every key and rule: a literal, or a request field that is a
    /// parameter.
    fn is_fixed(&self, e: &Expr) -> bool {
        match self.resolve(e) {
            Some(Operand::R(i)) => !self.keys.contains(i),
            Some(Operand::Literal(_)) => true,
            _ => false,
        }
    }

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

    /// The rule field that `e` asks to be one of some values, and each of them as an expression
    /// and the ` from ..` it reads, if any: `e` equates the field with a request field or
    /// literal, or is a role call linking it with one.
    fn values_of<'expr>(
        &self,
        e: &'expr Expr,
    ) -> Result<Option<(Operand<'expr>, Vec<ColumnValue>)>, Error> {
        let column = |e: &'expr Expr| self.resolve(e).filter(|o| matches!(o, Operand::P(_)));
        if let Some((left, right)) = equality(e) {
            let (column, value) = match (column(left), column(right)) {
                (Some(p), _) if self.is_fixed(right) => (p, right),
                (_, Some(p)) if self.is_fixed(left) => (p, left),
                _ => return Ok(None),
            };
            let value = value.deparse(self)?.sql;
            return Ok(Some((column, vec![ColumnValue::new(value)])));
        }
        let Expr::FnCall(call, _) = e else {
            return Ok(None);
        };
        let Ok(g) = call.name.parse() else {
            return Ok(None);
        };
        let arity = self.model.role(g).map(|role| role.fields().len());
        if call.op_token.is_some() || arity != Some(call.args.len()) {
            return Ok(None);
        }
        if !call.args[2..].iter().all(|arg| self.is_fixed(arg)) {
            return Ok(None);
        }
        let (member, role) = (&call.args[0], &call.args[1]);
        let (column, linked, value) = match (column(member), column(role)) {
            (Some(p), _) if self.is_fixed(role) => (p, 0, 1),
            (_, Some(p)) if self.is_fixed(member) => (p, 1, 0),
            _ => return Ok(None),
        };
        let rows = self.closure_rows(call, g, &closure_alias(g), Some(linked))?;
        let named = (!self.links_equal_values(call, g))
            .then(|| call.args[value].deparse(self).and_then(Sql::into_text))
            .transpose()?
            .map(ColumnValue::new);
        let linked = ColumnValue {
            expression: if linked == 0 { rows.member } else { rows.role },
            from_clause: format!(
                " from {from} where {conditions}",
                from = rows.from_clause,
                conditions = rows.where_clause
            ),
        };
        Ok(Some((column, named.into_iter().chain([linked]).collect())))
    }

    /// Recognizes a group of `||` conditions that each ask one rule field to be one of some
    /// values (see `values_of`): `p.x == a || p.x == "*" || g(a, p.x)` is then
    /// `p.x = any (array(select a union all select '*' union all <a and its roles>))`.
    fn one_of(&self, disjuncts: &[Expr]) -> Result<Option<String>, Error> {
        let Some((column, values)) = self.one_of_values(disjuncts)? else {
            return Ok(None);
        };
        Ok(Some(format!(
            "({column} = any (array({values})))",
            column = column.deparse(self)?.sql,
            values = values
                .iter()
                .map(
                    |ColumnValue {
                         expression,
                         from_clause,
                     }| { format!("select {expression}{from_clause}") }
                )
                .join(" union all ")
        )))
    }

    /// The rule field that every one of `disjuncts` asks to be one of some values, and each of
    /// them (see `values_of`).
    fn one_of_values<'expr>(
        &self,
        disjuncts: &'expr [Expr],
    ) -> Result<Option<(Operand<'expr>, Vec<ColumnValue>)>, Error> {
        let values: Option<Vec<_>> = disjuncts
            .iter()
            .map(|disjunct| self.values_of(disjunct))
            .try_collect()?;
        let Some(values) = values else {
            return Ok(None);
        };
        let Ok(column) = values.iter().map(|&(p, _)| p).all_equal_value() else {
            return Ok(None);
        };
        Ok(Some((
            column,
            values
                .into_iter()
                .flat_map(|(_, values)| values)
                .unique()
                .collect(),
        )))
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
                .then(|| self.equated(&call.args[i]))
                .transpose()
        };
        let (member, role, dom) = (arg(0)?, arg(1)?, arg(2)?);
        Ok(self
            .model
            .closure_rows(g, alias, member.as_deref(), role.as_deref(), dom.as_deref()))
    }
}

impl Deparse for Operand<'_> {
    fn deparse(&self, bound: &Bound) -> Result<Sql, Error> {
        let sql = match self {
            Operand::R(i) if bound.keys.contains(*i) => {
                format!("keys.{key}", key = bound.model.key_column(bound.r, *i))
            }
            Operand::R(i) => format!("${param}", param = i + 1),
            Operand::P(i) => bound.rule_field(*i),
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
            Expr::Or(terms, _) if let Some(one_of) = bound.one_of(terms)? => {
                Ok(Sql::new(one_of, SqlType::Bool))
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
                    let (collate, right_collate) = if left.sql_type != SqlType::Text {
                        ("", "")
                    } else if ordered {
                        (" collate \"C\"", "")
                    } else {
                        (
                            bound.column_collation(&args[0]),
                            bound.column_collation(&args[1]),
                        )
                    };
                    Ok(Sql::new(
                        format!(
                            "({left}{collate} {sql_op} {right}{right_collate})",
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
            let (member, role) = (bound.equated(&args[0])?, bound.equated(&args[1])?);
            let rule_bound = |a: &Expr| !bound.is_fixed(a);
            // A call that joins its closure where it may be under an `||` or a `!`: a left join.
            if bound.closure_joined(self).is_some() {
                let alias = bound.next_closure_alias(g);
                let rows = bound.closure_rows(self, g, &alias, None)?;
                bound.closure_joins.borrow_mut().push(format!(
                    " left join {closure} on {conditions}",
                    closure = rows.join_item(),
                    conditions = rows.where_clause
                ));
                return Ok(Sql::new(
                    format!("({member} = {role} or {alias}.member is not null)"),
                    SqlType::Bool,
                ));
            }
            // With the request side fixed, the rule column takes one of a few values: as an array,
            // they probe the rule indexes, where an IN join could scan every rule of the other fields.
            let sql = match (rule_bound(&args[0]), rule_bound(&args[1])) {
                (false, true) => {
                    let rows = bound.closure_rows(self, g, &closure_alias(g), Some(1))?;
                    format!(
                        "({role} = any (array(select {member} union all select {roles} from {from} where {conditions})))",
                        roles = rows.role,
                        from = rows.from_clause,
                        conditions = rows.where_clause
                    )
                }
                (true, false) => {
                    let rows = bound.closure_rows(self, g, &closure_alias(g), Some(0))?;
                    format!(
                        "({member} = any (array(select {role} union all select {members} from {from} where {conditions})))",
                        members = rows.member,
                        from = rows.from_clause,
                        conditions = rows.where_clause
                    )
                }
                _ => {
                    let rows = bound.closure_rows(self, g, &closure_alias(g), None)?;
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
                    ..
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
    /// What is before the `*` of the pattern.
    prefix: String,
    prefixed: String,
}

impl KeyMatch {
    fn try_new(bound: &Bound, key: &Expr, pattern: &Expr) -> Result<Self, Error> {
        let exact = format!(
            "{key} = {pattern}",
            key = bound.equated(key)?,
            pattern = bound.equated(pattern)?
        );
        let key = key.deparse(bound)?.into_text()?;
        let pattern = pattern.deparse(bound)?.into_text()?;
        let prefix = format!("left({pattern}, strpos({pattern}, '*') - 1)");
        Ok(KeyMatch {
            exact,
            has_wildcard: format!("strpos({pattern}, '*') > 0"),
            prefixed: format!("starts_with({key}, {prefix})"),
            prefix,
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
    /// The rules of policy definition `rules` as FROM items: the rule table under its `rule_alias`, and
    /// `no_rules`, one row where the table has none. Without rules, casbin-go evaluates the
    /// matcher once against an empty rule, as it does when there are no rules: a single
    /// all-empty allow rule.
    fn rule_sources(&self, rules: Option<Key<'p'>>) -> (String, Option<String>) {
        let Some(rules) = rules else {
            return ("(select null::bigint as id) p".into(), None);
        };
        let rule_table = self.rule_table(rules);
        (
            format!("{rule_table} {alias}", alias = rule_alias(Some(rules))),
            Some(format!(
                "(select where not exists (select 1 from {rule_table})) no_rules"
            )),
        )
    }

    /// The rule table and the empty rule as one FROM item under its `rule_alias`, for the decision query.
    fn rules_from_item(&self, rules: Option<Key<'p'>>) -> String {
        let Some(rules) = rules else {
            return "(select null::bigint as id) p".into();
        };
        let empty = self.policies[rules]
            .iter()
            .map(|field| match field {
                Field::Eft => "'allow'",
                _ => "''",
            })
            .join(", ");
        let rule_table = self.rule_table(rules);
        format!(
            "(select id, {columns} from {rule_table} union all \
             select null, {empty} where not exists (select 1 from {rule_table})) {alias}",
            columns = self.field_columns(rules).join(", "),
            alias = rule_alias(Some(rules))
        )
    }

    /// `r_<name>`, the name of the column of field `i` of request definition `r` in the keys of
    /// a check. Checks of one key chain where their definitions name its fields alike.
    pub fn key_name(&self, r: Option<Key<'r'>>, i: usize) -> String {
        format!("r_{name}", name = self.requests[r.unwrap_or_default()][i])
    }

    fn key_column(&self, r: Option<Key<'r'>>, i: usize) -> String {
        self.key_name(r, i).quote_ident()
    }

    /// Column `<alias>.<name>` of `field`, found by name, in the rules of policy definition
    /// `rules`.
    fn rule_column(&self, alias: &str, rules: Option<Key<'p'>>, field: &Field) -> Option<String> {
        let i = self.policies[rules?].iter().position(|f| f == field)?;
        Some(format!(
            "{alias}.{column}",
            column = self.field_columns(rules?)[i]
        ))
    }

    /// The model with the definitions matcher `m` reads.
    pub(crate) fn bound(&self, m: &Matcher) -> Bound<'_> {
        self.bound_definitions(m.r, m.p)
    }

    /// The model with request definition `r` and policy definition `p`.
    fn bound_definitions(&self, r: Option<Key<'r'>>, p: Option<Key<'p'>>) -> Bound<'_> {
        Bound {
            model: self,
            r,
            p,
            rules: p,
            keys: FieldSet::default(),
            empty_rule: false,
            nonempty: FieldSet::default(),
            closure_joins: RefCell::default(),
            join_aliases: RefCell::default(),
        }
    }

    /// `select <decision>` of matcher `m` and `effect` for request fields $1..$n, over the rules of
    /// policy definition `rules` (see `Matcher::rules`): what pgcasbin.enforce() runs.
    pub(crate) fn compile_decision_query(
        &self,
        m: &Matcher,
        effect: Effect,
        rules: Option<Key<'p'>>,
    ) -> Result<String, Error> {
        let matches = m.root.deparse(&self.bound(m))?.into_bool()?;
        let rules_from_item = self.rules_from_item(rules);
        let rule_alias = rule_alias(rules);
        let column = |field: Field| self.rule_column(&rule_alias, rules, &field);
        let exists_matching = |eft_value: &str| {
            let eft_condition = column(Field::Eft).map_or_else(String::new, |eft| {
                format!(
                    "{eft} = {eft_value} and ",
                    eft_value = eft_value.quote_literal()
                )
            });
            format!("exists (select 1 from {rules_from_item} where {eft_condition}{matches})")
        };
        let decision = match (effect, column(Field::Eft)) {
            (Effect::DenyOverride, Some(_)) => {
                format!("not {denied}", denied = exists_matching("deny"))
            }
            (Effect::DenyOverride, None) => "true".into(),
            (Effect::AllowAndNotDeny, Some(_)) => format!(
                "{allowed} and not {denied}",
                allowed = exists_matching("allow"),
                denied = exists_matching("deny")
            ),
            (Effect::Priority | Effect::SubjectPriority, Some(eft)) => {
                let (level_join, order) = self.priority_order(effect, rules, &rule_alias);
                format!(
                    "coalesce((select {eft} = 'allow' from {rules_from_item}{level_join} \
                     where {eft} in ('allow', 'deny') and {matches} order by {order} limit 1), false)"
                )
            }
            _ => exists_matching("allow"),
        };
        Ok(format!("select {decision}"))
    }

    /// How a priority `effect` orders rules `alias` of policy definition `rules`, the first
    /// deciding: ` left join <subject levels> l ..`, if it reads them, and the ORDER BY list.
    fn priority_order(
        &self,
        effect: Effect,
        rules: Option<Key<'p'>>,
        alias: &str,
    ) -> (String, String) {
        let subject_priority = effect == Effect::SubjectPriority;
        let level_join = if subject_priority {
            format!(
                " left join {subject_levels} l on {level_dom} = {policy_dom} and l.name = {subject}",
                subject_levels = self.subject_level_table(),
                level_dom = self.dom_column(Key::default(), "l"),
                policy_dom = self
                    .rule_column(alias, rules, &Field::Dom)
                    .unwrap_or_else(|| "''".into()),
                subject = rules.map_or_else(
                    || "''".into(),
                    |rules| format!("{alias}.{subject}", subject = self.field_columns(rules)[0])
                ),
            )
        } else {
            String::new()
        };
        let order = self
            .rule_column(alias, rules, &Field::Priority)
            .map(|priority| format!("nullif({priority}, '')::int nulls last"))
            .into_iter()
            .chain(subject_priority.then(|| "coalesce(l.level, 0) desc".into()))
            .chain([format!("{alias}.id")])
            .join(", ");
        (level_join, order)
    }

    /// The values of the key fields of `check` that matcher `m` allows with `effect` over the
    /// rules of policy definition `rules`, the other fields being $1..$n. It is
    /// `compile_decision_query` unnested (Neumann, "Unnesting Arbitrary Queries"): the keys join
    /// the rules they match, and the effect is taken per key. Where every match equates the key
    /// with columns of the rules or of a closure joining them, these give the keys and none are
    /// read; under deny-override they give the keys denied instead, if the check allows that.
    /// The empty rule has an arm only where it may match.
    pub(crate) fn compile_allowed_query(
        &self,
        m: &Matcher,
        effect: Effect,
        rules: Option<Key<'p'>>,
        check: Check,
    ) -> Result<AllowedQuery, Error> {
        let Check {
            keys,
            nonempty,
            ordinal,
        } = check;
        let bound = Bound {
            keys,
            rules,
            nonempty,
            ..self.bound(m)
        };
        let arms = bound.to_arms(&m.root)?;
        let (rules_from_item, no_rules) = self.rule_sources(rules);
        let empty_rule_arms = match no_rules {
            Some(_) => Bound {
                keys,
                rules,
                empty_rule: true,
                nonempty,
                ..self.bound(m)
            }
            .to_arms(&m.root)?,
            None => vec![],
        };
        let key_fields = keys
            .iter()
            .take_while(|&i| i < self.requests[m.r.unwrap_or_default()].len())
            .collect_vec();
        let key_list =
            |key: &dyn Fn(usize) -> String| key_fields.iter().map(|&i| key(i)).join(", ");
        let key = |i: usize| self.key_column(m.r, i);
        let key_names = key_list(&key);
        let key_columns = key_list(&|i| format!("keys.{key}", key = key(i)));
        let cte_prefix = format!(
            "enforce{ordinal}_{rule_alias}",
            rule_alias = rule_alias(rules)
        );
        let rule_alias = rule_alias(rules);
        let eft = self.rule_column(&rule_alias, rules, &Field::Eft);
        let by_priority = matches!(effect, Effect::Priority | Effect::SubjectPriority);
        // An arm names its keys where columns of the rules or of a closure give every key field.
        let names_keys = |arm: &Arm| {
            !arm.needs_keys()
                && key_fields
                    .iter()
                    .all(|i| arm.key_columns.iter().any(|(field, _)| field == i))
        };
        let needs_keys = !arms.iter().all(names_keys);
        // Deny-override allows the keys that no rule denies: read from the rules, the keys are
        // the denied ones.
        let selects_denied = effect == Effect::DenyOverride && eft.is_some() && !needs_keys;
        let reads_keys = needs_keys || effect == Effect::DenyOverride && !selects_denied;
        let where_clause = |conditions: &str| {
            if conditions.is_empty() {
                String::new()
            } else {
                format!(" where {conditions}")
            }
        };
        // The rule of a match: its id and the fields a priority effect reads.
        let priority_fields = rules
            .iter()
            .flat_map(|&rules| self.policies[rules].iter().zip(self.field_columns(rules)))
            .enumerate()
            .filter(|(j, (field, _))| {
                matches!(field, Field::Eft | Field::Priority)
                    || effect == Effect::SubjectPriority && (*j == 0 || **field == Field::Dom)
            })
            .map(|(_, field_column)| field_column)
            .collect_vec();
        let rule_columns = std::iter::once(format!("{rule_alias}.id"))
            .chain(
                priority_fields
                    .iter()
                    .map(|(_, column)| format!("{rule_alias}.{column}")),
            )
            .join(", ");
        let empty_rule_columns = std::iter::once("null::bigint as id".to_owned())
            .chain(priority_fields.iter().map(|(field, column)| {
                format!(
                    "{value} as {column}",
                    value = empty_rule_value(field).quote_literal()
                )
            }))
            .join(", ");
        let rule_sources = std::iter::once((&arms, &rules_from_item, &rule_columns, false))
            .chain(
                no_rules
                    .iter()
                    .map(|no_rules| (&empty_rule_arms, no_rules, &empty_rule_columns, true)),
            )
            .collect_vec();
        let decides = eft
            .as_ref()
            .filter(|_| by_priority)
            .map(|eft| format!("{eft} in ('allow', 'deny')"));
        let eft_condition = |eft_value: &str| {
            eft.as_ref()
                .map(|eft| format!("{eft} = {eft_value}", eft_value = eft_value.quote_literal()))
        };
        // The arms of a key domain read the rules from a CTE, with what they all ask of them.
        let shared_rules = (reads_keys && rules.is_some() && !arms.is_empty()).then(|| {
            let eft_value = match effect {
                Effect::DenyOverride => Some("deny"),
                Effect::AllowAndNotDeny | Effect::Priority | Effect::SubjectPriority => None,
                _ => Some("allow"),
            };
            SharedRules::new(&arms, ordinal, format!("{cte_prefix}_rules"), eft_value)
        });
        let unshared_rule_joins = |arm: &Arm, shared_rules: Option<&SharedRules>| {
            arm.rule_joins
                .iter()
                .filter(|&join| !shared_rules.is_some_and(|shared| shared.joins.contains(join)))
                .map(|join| match shared_rules {
                    Some(shared) => shared.to_join_clause(join, false),
                    None => join.to_join_clause(None, false),
                })
                .join("")
        };
        // `select from ..` per arm that does not name its keys: the rules that may allow a key
        // through it. Unless there is one, the rules that name their keys give every key
        // allowed, and the other rows are not read.
        let unnamed_key_rules = shared_rules
            .as_ref()
            .filter(|_| effect != Effect::DenyOverride && arms.iter().any(names_keys))
            .map(|shared| {
                let allows = (shared.eft_value != Some("allow"))
                    .then(|| eft_condition("allow"))
                    .flatten();
                arms.iter()
                    .filter(|&arm| !names_keys(arm))
                    .map(|arm| {
                        let conditions = arm
                            .rule_conditions
                            .iter()
                            .filter(|&condition| !shared.conditions.contains(condition))
                            .cloned()
                            .chain(allows.clone())
                            .join(" and ");
                        format!(
                            "select from {cte_name} {rule_alias}{rule_joins}{where_clause}",
                            cte_name = shared.cte_name,
                            rule_joins = unshared_rule_joins(arm, Some(shared)),
                            where_clause = where_clause(&conditions),
                        )
                    })
                    .chain(
                        no_rules
                            .iter()
                            .filter(|_| !empty_rule_arms.is_empty())
                            .map(|no_rules| format!("select from {no_rules}")),
                    )
                    .unique()
                    .join(" union all ")
            });
        let keys_cte_name = format!("{cte_prefix}_keys");
        let keys_from_item = match unnamed_key_rules {
            Some(_) => format!("{keys_cte_name} keys"),
            None => "keys".to_owned(),
        };
        // `select <keys>[, <rule>] from [keys join] <rules> ..`: the keys that `arm` matches
        // with the rules of a rule source, read from `keys_from_item` if given, or else from the
        // columns naming them: the key fields that have one.
        let arm_query = |arm: &Arm,
                         (rules_from_item, rule_columns, is_empty_rule): (
            &String,
            &String,
            bool,
        ),
                         with_rule: bool,
                         eft_value: Option<&str>,
                         denied: Option<&str>,
                         keys_from_item: Option<&str>| {
            let shared_rules = shared_rules.as_ref().filter(|_| !is_empty_rule);
            let is_shared =
                |shares: &dyn Fn(&SharedRules) -> bool| shared_rules.is_some_and(shares);
            // What the empty rule's effect decides is the same for all its arms.
            let of_rule = |condition: Option<String>| condition.filter(|_| !is_empty_rule);
            let rule_conditions = arm
                .rule_conditions
                .iter()
                .filter(|&condition| !is_shared(&|shared| shared.conditions.contains(condition)))
                .cloned()
                .chain(of_rule(decides.clone()).filter(|_| shared_rules.is_none()));
            let eft_condition = of_rule(
                eft_value
                    .filter(|&value| !is_shared(&|shared| shared.eft_value == Some(value)))
                    .and_then(eft_condition),
            );
            let rule_joins = unshared_rule_joins(arm, shared_rules);
            let rules_from_item = shared_rules.map_or_else(
                || rules_from_item.clone(),
                |shared| format!("{cte_name} {rule_alias}", cte_name = shared.cte_name),
            );
            let rule = if with_rule {
                format!(", {rule_columns}")
            } else {
                String::new()
            };
            let rule_closure_joins = arm.rule_closure_joins.join("");
            if let Some(keys_from_item) = keys_from_item {
                let on_clause = rule_conditions
                    .chain(arm.conditions.iter().cloned())
                    .chain(eft_condition)
                    .join(" and ");
                return format!(
                    "select {key_columns}{rule} from {keys_from_item}{key_closure_joins} join {rules_from_item} \
                     on {on_clause}{rule_joins}{rule_closure_joins}{where_clause}",
                    key_closure_joins = arm.key_closure_joins.join(""),
                    on_clause = if on_clause.is_empty() {
                        "true"
                    } else {
                        &on_clause
                    },
                    where_clause = where_clause(&arm.filters.join(" and ")),
                );
            }
            let columns_of = |i: usize| {
                arm.key_columns
                    .iter()
                    .filter(move |(field, _)| *field == i)
                    .map(|(_, column)| column)
            };
            let named_fields = key_fields
                .iter()
                .filter(|&&i| columns_of(i).next().is_some());
            // The columns equal to one key field are equal.
            let same_key = key_fields.iter().flat_map(|&i| {
                columns_of(i)
                    .tuple_windows()
                    .map(|(a, b)| format!("{a} = {b}"))
            });
            let not_denied = denied.filter(|_| !is_empty_rule).map(|denied| {
                format!(
                    "({keys}) not in ({denied})",
                    keys = named_fields
                        .clone()
                        .filter_map(|&i| columns_of(i).next())
                        .join(", ")
                )
            });
            let conditions = rule_conditions
                .chain(same_key)
                .chain(eft_condition)
                .chain(arm.filters.iter().cloned())
                .chain(not_denied)
                .join(" and ");
            format!(
                "select {columns} from {rules_from_item}{rule_joins}\
                 {keyless_closure_joins}{rule_closure_joins}{where_clause}",
                columns = named_fields
                    .clone()
                    .filter_map(|&i| columns_of(i).next().map(|column| (column, key(i))))
                    .map(|(column, key)| format!("{column} as {key}"))
                    .chain(with_rule.then(|| rule_columns.clone()))
                    .join(", "),
                keyless_closure_joins = arm.keyless_closure_joins.join(""),
                where_clause = where_clause(&conditions),
            )
        };
        // The arms of every rule source: the keys with the rules of effect `eft_value`, if
        // given, matching them, but for the keys that `denied` selects, if given. The empty
        // rule allows, and is read where no rule denies.
        let matched = |with_rule: bool,
                       eft_value: Option<&str>,
                       denied: Option<&str>,
                       keys_from_item: Option<&str>| {
            rule_sources
                .iter()
                .filter(|&&(.., is_empty_rule)| !(is_empty_rule && eft_value == Some("deny")))
                .flat_map(|&(arms, rules_from_item, rule_columns, is_empty_rule)| {
                    arms.iter()
                        .map(move |arm| (arm, (rules_from_item, rule_columns, is_empty_rule)))
                })
                .map(|(arm, rule_source)| {
                    arm_query(
                        arm,
                        rule_source,
                        with_rule,
                        eft_value,
                        denied,
                        keys_from_item,
                    )
                })
                .unique()
                .join(" union all ")
        };
        // `, <keys> as (..)`: the keys of the rows if a rule may allow one it does not name, or
        // else those of them that the rules name, a join that either side may lead. One of the
        // two is read.
        let keys_cte = unnamed_key_rules.as_ref().map(|unnamed_key_rules| {
            let named = arms
                .iter()
                .filter(|&arm| names_keys(arm))
                .map(|arm| {
                    let rule_source = (&rules_from_item, &rule_columns, false);
                    arm_query(arm, rule_source, false, Some("allow"), None, None)
                })
                .unique()
                .join(" union all ");
            format!(
                ", {keys_cte_name}({key_names}) as (\
                   with unnamed_key_rules as materialized ({unnamed_key_rules}) \
                   select {key_columns} from keys where exists (select from unnamed_key_rules) \
                   union select {key_columns} from keys where ({row_keys}) in ({named}) \
                   and not exists (select from unnamed_key_rules))",
                row_keys = key_list(&|i| format!("keys.{key} collate \"default\"", key = key(i)))
            )
        });
        let keys_read = reads_keys.then_some(keys_from_item.as_str());
        // The keys of `keys_from_item`, or of the rules, that the first rule matching them
        // allows if `allowed`, or else denies: `matched` are rules with their key.
        let decided_by_priority = |keys_from_item: Option<&str>, allowed: bool| {
            let (level_join, order) = self.priority_order(effect, rules, "matched");
            // Keys read from the rules are sorted by bytes, as those of a key domain are.
            let collation = if keys_from_item.is_some() {
                ""
            } else {
                " collate \"C\""
            };
            let keys_order = key_list(&|i| format!("matched.{key}{collation}", key = key(i)));
            format!(
                "select {decided_columns} from (select distinct on ({keys_order}) {matched_keys}, \
                 {eft} = 'allow' as allowed from ({matched}) matched{level_join} \
                 order by {keys_order}, {order}) decided where {not}decided.allowed",
                decided_columns = key_list(&|i| format!("decided.{key}", key = key(i))),
                matched_keys = key_list(&|i| format!("matched.{key}", key = key(i))),
                eft = self
                    .rule_column("matched", rules, &Field::Eft)
                    .expect("the effect of a rule"),
                matched = matched(true, None, None, keys_from_item),
                not = if allowed { "" } else { "not " },
            )
        };
        let allowed = match (effect, &eft) {
            (Effect::DenyOverride, Some(_)) if selects_denied => {
                matched(false, Some("deny"), None, keys_read)
            }
            (Effect::DenyOverride, Some(_)) => format!(
                "select {key_columns} from keys except ({denied})",
                denied = matched(false, Some("deny"), None, keys_read)
            ),
            (Effect::DenyOverride, None) => format!("select {key_columns} from keys"),
            // Keys read from the rules are not NULL, as NOT IN needs: the allowed keys then stay
            // joins that the query's rows can reach through.
            (Effect::AllowAndNotDeny, Some(_)) if !reads_keys => {
                let denied = matched(false, Some("deny"), None, None);
                matched(false, Some("allow"), Some(&denied), None)
            }
            (Effect::AllowAndNotDeny, Some(_)) => format!(
                "({allowed}) except ({denied})",
                allowed = matched(false, Some("allow"), None, keys_read),
                denied = matched(false, Some("deny"), None, keys_read)
            ),
            (Effect::Priority | Effect::SubjectPriority, Some(_)) => {
                decided_by_priority(keys_read, true)
            }
            _ => matched(false, Some("allow"), None, keys_read),
        };
        // `, <value sets> as materialized (..), <rules> as not materialized (select <the columns the
        // arms read> ..)`. The values are few and read once. The rules stay part of each arm,
        // which looks up those of its keys: read once, they would be those of every key.
        let rule_ctes = |read_by: &[&str], materialized: &str| {
            shared_rules
                .as_ref()
                .zip(rules)
                .map_or_else(String::new, |(shared, rules)| {
                    let columns = std::iter::once(format!("{rule_alias}.id"))
                        .chain(
                            self.field_columns(rules)
                                .iter()
                                .map(|column| format!("{rule_alias}.{column}"))
                                .filter(|column| {
                                    read_by.iter().any(|sql| sql.contains(column.as_str()))
                                }),
                        )
                        .join(", ");
                    let conditions = shared
                        .conditions
                        .iter()
                        .cloned()
                        .chain(decides.clone())
                        .chain(shared.eft_value.and_then(eft_condition))
                        .join(" and ");
                    format!(
                        "{value_sets}, {cte_name}({column_names}) as {materialized} \
                 (select {columns} from {rules_from_item}{joins}{where_clause})",
                        column_names = columns.split(", ").map(unqualified).join(", "),
                        value_sets = shared
                            .value_sets
                            .iter()
                            .map(|(values_query, cte_name, column)| format!(
                                ", {cte_name}({column}) as materialized ({values_query})"
                            ))
                            .join(""),
                        cte_name = shared.cte_name,
                        joins = shared
                            .joins
                            .iter()
                            // The sets of values first, which then follow the rules alone.
                            .sorted_by_key(|join| matches!(join, RuleJoin::Closure(_)))
                            .map(|join| shared.to_join_clause(join, true))
                            .join(""),
                        where_clause = where_clause(&conditions),
                    )
                })
        };
        let keys_cte = keys_cte.unwrap_or_default();
        let ctes = format!(
            "{rule_ctes}{keys_cte}",
            rule_ctes = rule_ctes(&[&allowed, &keys_cte], "not materialized")
        );
        // The rules alone tell the keys they match where every arm does: an arm's list holds
        // the key fields it names, or the prefixes of one, of the rules that allow.
        let row_filter = shared_rules
            .as_ref()
            .filter(|_| {
                effect != Effect::DenyOverride
                    && empty_rule_arms.is_empty()
                    && arms.iter().all(Arm::matches_keys_by_rules)
            })
            .map(|shared| {
                let rule_source = (&rules_from_item, &rule_columns, false);
                let field_names = &self.requests[m.r.unwrap_or_default()];
                // Each with the queries of what the rules that allow match, and of those that deny.
                let mut lists: Vec<(MatchList, Vec<String>, Vec<String>)> = vec![];
                for arm in &arms {
                    let (by_prefix, arm) = match &arm.key_prefixes[..] {
                        [(i, prefix)] => (
                            true,
                            Arm {
                                key_columns: vec![(*i, prefix.clone())],
                                ..arm.clone()
                            },
                        ),
                        _ => (false, arm.clone()),
                    };
                    let list = MatchList {
                        key_filters: arm.key_filters.clone(),
                        fields: key_fields
                            .iter()
                            .copied()
                            .filter(|i| arm.key_columns.iter().any(|(field, _)| field == i))
                            .collect(),
                        by_prefix,
                    };
                    let [allow_query, deny_query] = ["allow", "deny"].map(|eft_value| {
                        let with_rule = eft_value == "deny";
                        arm_query(&arm, rule_source, with_rule, Some(eft_value), None, None)
                    });
                    match lists.iter_mut().find(|(listed, ..)| *listed == list) {
                        Some((_, allow_queries, deny_queries)) => {
                            allow_queries.push(allow_query);
                            deny_queries.push(deny_query);
                        }
                        None => lists.push((list, vec![allow_query], vec![deny_query])),
                    }
                }
                let row_keys_cte_name = format!("enforce{ordinal}_row_keys");
                let row_keys = format!("{row_keys_cte_name} keys");
                let denies = eft.is_some()
                    && matches!(
                        effect,
                        Effect::AllowAndNotDeny | Effect::Priority | Effect::SubjectPriority
                    );
                // Whether a rule `matched` that denies does so whatever the others are: no rule
                // that allows comes before it, or the effect has no order. A rule whose priority
                // cannot be told here is not known to come first.
                let first_allow_cte_name = format!("{cte_prefix}_first_allow");
                let priority = |alias: &str, unknown: i64| {
                    self.rule_column(alias, rules, &Field::Priority)
                        .map_or_else(
                            || "0::bigint".to_owned(),
                            |priority| {
                                format!(
                                    "case when {priority} = '' then {last} \
                                 when {priority} ~ '^[+-]?[0-9]{{1,9}}$' then {priority}::bigint \
                                 else '{unknown}'::bigint end",
                                    last = i64::from(i32::MAX) + 1,
                                )
                            },
                        )
                };
                let (first_allow_cte, denies_first) = match effect {
                    Effect::Priority if denies => (
                        format!(
                            ", {first_allow_cte_name}(priority, id) as (\
                               select {priority}, allowing.id from (\
                                 select {columns} from {rules} {rule_alias}{where_clause}{group_by}\
                               ) allowing order by 1, 2 limit 1)",
                            priority = priority("allowing", i64::MIN),
                            columns = self
                                .rule_column(&rule_alias, rules, &Field::Priority)
                                .into_iter()
                                .chain([format!("min({rule_alias}.id) as id")])
                                .join(", "),
                            rules = shared.cte_name,
                            where_clause =
                                where_clause(&eft_condition("allow").unwrap_or_default()),
                            group_by = self
                                .rule_column(&rule_alias, rules, &Field::Priority)
                                .map_or_else(
                                    || " having count(*) > 0".to_owned(),
                                    |priority| format!(" group by {priority}")
                                ),
                        ),
                        format!(
                            "coalesce(({priority}, matched.id) < \
                             (select priority, id from {first_allow_cte_name}), true)",
                            priority = priority("matched", i64::MAX)
                        ),
                    ),
                    Effect::AllowAndNotDeny => (String::new(), "true".to_owned()),
                    _ => (String::new(), "false".to_owned()),
                };
                let mut names: Vec<String> = vec![];
                let mut allow_lists = vec![];
                let (list_ctes, tests, first_denied, row_key_tests): (
                    Vec<_>,
                    Vec<_>,
                    Vec<_>,
                    Vec<_>,
                ) = lists
                    .iter()
                    .map(|(list, allow_queries, deny_queries)| {
                        let name = list
                            .fields
                            .iter()
                            .map(|&i| identifier_part(&field_names[i]))
                            .chain(list.fields.is_empty().then(|| "any".to_owned()))
                            .chain(list.by_prefix.then(|| "prefix".to_owned()))
                            .join("_");
                        names.push(name.clone());
                        let name = match names.iter().filter(|&listed| *listed == name).count() {
                            1 => name,
                            n => format!("{name}_{n}"),
                        };
                        let allow_cte_name = format!("{cte_prefix}_allow_{name}");
                        let deny_cte_name = format!("{cte_prefix}_denied_{name}");
                        allow_lists.push(AllowList {
                            cte_name: allow_cte_name.as_str().into(),
                            fields: list.fields.clone(),
                            by_prefix: list.by_prefix,
                        });
                        let columns = if list.by_prefix {
                            "prefix".to_owned()
                        } else {
                            list.fields.iter().map(|&i| key(i)).join(", ")
                        };
                        let columns_and = |last: &str| {
                            Some(columns.as_str())
                                .filter(|columns| !columns.is_empty())
                                .into_iter()
                                .chain(Some(last).filter(|last| !last.is_empty()))
                                .join(", ")
                        };
                        let allow_cte = format!(
                            ", {allow_cte_name}{column_list} as ({queries})",
                            column_list = if columns.is_empty() {
                                String::new()
                            } else {
                                format!("({columns})")
                            },
                            queries = allow_queries.iter().unique().join(" union all "),
                        );
                        let deny_cte = denies.then(|| {
                            format!(
                                ", {deny_cte_name}({listed}) as (select {selected} \
                                 from ({queries}) matched({matched}))",
                                listed = columns_and("first"),
                                selected = columns_and(&denies_first),
                                queries = deny_queries.iter().unique().join(" union all "),
                                matched = columns_and(
                                    &rule_columns.split(", ").map(unqualified).join(", ")
                                ),
                            )
                        });
                        let ctes = std::iter::once(allow_cte).chain(deny_cte).join("");
                        // Whether a key is of the list `name`, of its rows that `which` selects.
                        let is_listed = |name: &str, which: &str, of_row: bool| {
                            let from = format!("from {name}{}", where_clause(which));
                            let keys = |collation: &str| {
                                list.fields
                                    .iter()
                                    .map(|&i| {
                                        let key = if of_row {
                                            format!("keys.{key}", key = key(i))
                                        } else {
                                            format!("${param}", param = i + 1)
                                        };
                                        format!("{key} collate {collation}")
                                    })
                                    .join(", ")
                            };
                            let is_listed = if list.by_prefix {
                                format!(
                                    "{key} ^@ any (array(select prefix {from}))",
                                    key = keys("\"C\"")
                                )
                            } else if list.fields.is_empty() {
                                format!("exists (select {from})")
                            } else {
                                format!(
                                    "({keys}) in (select {columns} {from})",
                                    keys = keys("\"default\"")
                                )
                            };
                            let test = list
                                .key_filters
                                .iter()
                                .map(|filter| {
                                    if of_row {
                                        filter.of_keys.clone()
                                    } else {
                                        filter.of_parameters.clone()
                                    }
                                })
                                .chain([is_listed])
                                .join(" and ");
                            format!("({test})")
                        };
                        let test = is_listed(&allow_cte_name, "", false);
                        let first_denied = is_listed(&deny_cte_name, "first", false);
                        let allowed = is_listed(&allow_cte_name, "", true);
                        let denied = is_listed(&deny_cte_name, "not first", true);
                        let row_key_tests = RowKeyTests {
                            list,
                            allow_cte_name,
                            deny_cte_name,
                            allowed,
                            denied,
                        };
                        (ctes, test, first_denied, row_key_tests)
                    })
                    .multiunzip();
                let denied_cte_name = format!("{cte_prefix}_denied");
                let any_rule = |eft_value: &str| {
                    format!(
                        "exists (select from {rules} {rule_alias}{where_clause})",
                        rules = shared.cte_name,
                        where_clause = where_clause(
                            &(shared.eft_value != Some(eft_value))
                                .then(|| eft_condition(eft_value))
                                .flatten()
                                .unwrap_or_default()
                        ),
                    )
                };
                // Read once: a subject may have many rules.
                let denies_cte_name = format!("{cte_prefix}_denies");
                let any_rule_denies = format!("exists (select from {denies_cte_name})");
                let denies_cte = if denies {
                    format!(
                        ", {denies_cte_name} as materialized (\
                           select from {rules} {rule_alias}{where_clause} limit 1)",
                        rules = shared.cte_name,
                        where_clause = where_clause(&eft_condition("deny").unwrap_or_default())
                    )
                } else {
                    String::new()
                };
                // The distinct row keys that a rule that denies, but not first, matches: those of the first list of
                // names, a join that either side may lead, and where a rule denies through
                // another list, those of all rows. With one list of names, a key that a rule
                // denies without naming it is of the names that the rules that allow give, if
                // they name every key they match.
                let deny_matched = || {
                    let any_of = |tests: Vec<String>| {
                        format!("({tests})", tests = tests.iter().join(" or "))
                    };
                    let (named, unnamed): (Vec<_>, Vec<_>) = row_key_tests
                        .iter()
                        .partition(|tests| !tests.list.by_prefix && !tests.list.fields.is_empty());
                    let any_unnamed = |cte_name: for<'a> fn(&'a RowKeyTests) -> &'a str,
                                       which: &str| {
                        (!unnamed.is_empty()).then(|| {
                            any_of(
                                unnamed
                                    .iter()
                                    .map(|&tests| {
                                        format!(
                                            "exists (select from {cte_name}{where_clause})",
                                            cte_name = cte_name(tests),
                                            where_clause = where_clause(which)
                                        )
                                    })
                                    .collect(),
                            )
                        })
                    };
                    let denied_unnamed = any_unnamed(|tests| &tests.deny_cte_name, "not first");
                    let allowed_unnamed = any_unnamed(|tests| &tests.allow_cte_name, "");
                    // The names that rules deny, but for those that no key can be.
                    let denied_names = |tests: &RowKeyTests, columns: &str| {
                        format!(
                            "select {columns} from {deny_cte_name} denying \
                             where not first and {may_be_keys}",
                            deny_cte_name = tests.deny_cte_name,
                            may_be_keys = tests
                                .list
                                .fields
                                .iter()
                                .map(|&i| format!(
                                    "(${param} = '' or starts_with(denying.{key}, ${param}))",
                                    key = key(i),
                                    param = field_names.len() + i + 1
                                ))
                                .join(" and ")
                        )
                    };
                    let denied = any_of(row_key_tests.iter().map(|t| t.denied.clone()).collect());
                    let by_names = named.first().map(|tests| {
                        let columns = tests.list.fields.iter().map(|&i| key(i)).join(", ");
                        let denied_names = denied_names(tests, &columns);
                        let names = match (&denied_unnamed, &allowed_unnamed) {
                            (Some(denied_unnamed), Some(allowed_unnamed)) if named.len() == 1 => {
                                format!(
                                    "{denied_names} and not {denied_unnamed} \
                                     union all select {columns} from {allow_cte_name} \
                                     where {denied_unnamed} and not {allowed_unnamed}",
                                    allow_cte_name = tests.allow_cte_name,
                                )
                            }
                            (Some(denied_unnamed), _) => {
                                format!("{denied_names} and not {denied_unnamed}")
                            }
                            _ => denied_names,
                        };
                        format!(
                            "({keys}) in ({names})",
                            keys = tests
                                .list
                                .fields
                                .iter()
                                .map(|&i| format!("keys.{key} collate \"default\"", key = key(i)))
                                .join(", ")
                        )
                    });
                    let among_all = if let [_, others @ ..] = &named[..]
                        && !others.is_empty()
                    {
                        let any_row_is_read = any_of(
                            denied_unnamed
                                .iter()
                                .cloned()
                                .chain(others.iter().map(|tests| {
                                    format!("exists ({names})", names = denied_names(tests, ""))
                                }))
                                .collect(),
                        );
                        let allowed =
                            any_of(row_key_tests.iter().map(|t| t.allowed.clone()).collect());
                        Some(format!("{any_row_is_read} and {allowed}"))
                    } else {
                        denied_unnamed
                            .iter()
                            .zip(&allowed_unnamed)
                            .map(|(denied, allowed)| format!("{denied} and {allowed}"))
                            .next()
                    };
                    by_names
                        .iter()
                        .chain(&among_all)
                        .map(|conditions| {
                            format!(
                                "select distinct {copied_keys} from {row_keys} \
                                 where {any_rule_denies} and {conditions} and {denied}",
                                // A copy: a key stored out of line is fetched once, not at each
                                // comparison.
                                copied_keys =
                                    key_list(&|i| format!("keys.{key} || ''", key = key(i))),
                            )
                        })
                        .join(" union all ")
                };
                // A rule that denies first decides every key it matches, of which none is read.
                // Another may decide a key that one allows, where it is the first that matches.
                let decides_keys = denies && effect != Effect::AllowAndNotDeny;
                let denied_ctes = if decides_keys {
                    let deny_matched_cte_name = format!("{cte_prefix}_deny_matched");
                    format!(
                        ", {deny_matched_cte_name}({key_names}) as ({deny_matched}), \
                         {denied_cte_name}({key_names}) as ({denied})",
                        deny_matched = deny_matched(),
                        denied = decided_by_priority(
                            Some(&format!("{deny_matched_cte_name} keys")),
                            false
                        ),
                    )
                } else {
                    String::new()
                };
                let conditions = (denies && effect != Effect::SubjectPriority)
                    .then(|| {
                        format!(
                            "not ({any_rule_denies} and ({first_denied}))",
                            first_denied = first_denied.join(" or ")
                        )
                    })
                    .into_iter()
                    .chain([format!("({matches})", matches = tests.join(" or "))])
                    .chain(decides_keys.then(|| {
                        format!(
                            "not (({keys}) in (select {key_names} from {denied_cte_name}))",
                            keys = key_list(&|i| format!("${param} collate \"C\"", param = i + 1))
                        )
                    }))
                    .join(" and ");
                let list_ctes = format!("{first_allow_cte}{}{denies_cte}", list_ctes.join(""));
                RowFilter {
                    ctes: format!(
                        "{rule_ctes}{list_ctes}{denied_ctes}",
                        rule_ctes = rule_ctes(&[&list_ctes, &denied_ctes, "eft"], "materialized")
                    )
                    .into(),
                    condition: conditions.into(),
                    any_rule_allows: any_rule("allow").into(),
                    row_keys_cte_name: decides_keys.then(|| row_keys_cte_name.into()),
                    allow_lists,
                }
            });
        Ok(AllowedQuery {
            sql: allowed.into(),
            ctes: ctes.into(),
            row_filter,
            reads_keys,
            selects_keys: !keys_cte.is_empty(),
            r: m.r,
            allowed_cte_name: format!("{cte_prefix}_allowed").into(),
            selects_denied,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Check, FieldSet, Unescape};

    fn check(keys: FieldSet, nonempty: FieldSet) -> Check {
        Check {
            keys,
            nonempty,
            ordinal: 1,
        }
    }

    #[test]
    fn merges_alternatives_of_one_rule_field() {
        use crate::model::Context;
        use crate::model::tests::{RBAC_DOM, compile};

        let conf = RBAC_DOM.replace(
            "r.act == p.act",
            "(r.act == p.act || p.act == \"*\" || g2(r.act, p.act))",
        );
        let merged = compile(&conf, 10, None).unwrap();
        let decision_query = merged.decision_query(Context::default());
        assert!(
            decision_query
                .contains("(p.\"act\" = any (array(select $4 union all select '*' union all select g2_closure.role from")
                && !decision_query.contains("p.\"act\" = '*'"),
            "{decision_query}"
        );
    }

    /// The allowed query joins the keys with the rules through the closures of its role calls,
    /// whose reflexive rows link the equal values. Its arms read the rules from a CTE, with the
    /// conditions on the rules alone.
    #[test]
    fn allowed_query_joins_keys_with_rules() {
        use crate::matcher::FieldSet;
        use crate::model::Context;
        use crate::model::tests::{RBAC_DOM, compile};

        let model = compile(RBAC_DOM, 10, None).unwrap();
        let keys: FieldSet = [1, 2].into_iter().collect();
        let allowed_query =
            model.allowed_query(Context::default(), check(keys, FieldSet::default()));
        let sql = &allowed_query.sql;
        assert!(
            allowed_query.reads_keys
                && sql.starts_with("(select keys.\"r_dom\", keys.\"r_obj\" from keys join pgcasbin._role_closure_test__g g_closure on (g_closure.member = $1 and (g_closure.depth = 0 or g_closure.dom = keys.\"r_dom\" collate \"default\")) join pgcasbin._role_closure_test__g2 g2_closure on (g2_closure.member = keys.\"r_obj\" collate \"default\") join enforce1_p_rules p on g_closure.role = p.\"sub\" and (keys.\"r_dom\" collate \"default\" = p.\"dom\") and g2_closure.role = p.\"obj\" and p.\"eft\" = 'allow' union all select keys.\"r_dom\", keys.\"r_obj\" from keys join ")
                // The empty rule, with its fields as literals, allows.
                && sql.contains(" join (select where not exists (select 1 from pgcasbin.rule_test__p)) no_rules on ($4 = '') and g_closure.role = '' and (keys.\"r_dom\" collate \"default\" = '') and g2_closure.role = '') except (select keys.\"r_dom\", keys.\"r_obj\" from keys join ")
                // It is no arm of the denied keys.
                && sql.ends_with(" join enforce1_p_rules p on g_closure.role = p.\"sub\" and (keys.\"r_dom\" collate \"default\" = p.\"dom\") and g2_closure.role = p.\"obj\" and p.\"eft\" = 'deny')")
                && *allowed_query.ctes == *", enforce1_p_rules(id, \"sub\", \"dom\", \"obj\", \"eft\") as not materialized (select p.id, p.\"sub\", p.\"dom\", p.\"obj\", p.\"eft\" from pgcasbin.rule_test__p p where ($4 = p.\"act\"))"
                && !sql.contains(" as (")
                && !sql.contains("cross join")
                && !sql.contains(" left join "),
            "{sql}"
        );
    }

    /// Where every arm equates the key with a column, the allowed query reads the keys from
    /// the rules and the closures joining them.
    #[test]
    fn allowed_query_reads_no_keys_bound_by_equality() {
        use crate::matcher::FieldSet;
        use crate::model::Context;
        use crate::model::tests::{RBAC_DOM, compile};

        let model = compile(RBAC_DOM, 10, None).unwrap();
        let object: FieldSet = std::iter::once(2).collect();
        let allowed_query =
            model.allowed_query(Context::default(), check(object, FieldSet::default()));
        let sql = &allowed_query.sql;
        let matched = "from pgcasbin.rule_test__p p join pgcasbin._role_closure_test__g g_closure on (g_closure.member = $1 and g_closure.role = p.\"sub\" and (g_closure.depth = 0 or g_closure.dom = $2)) join pgcasbin._role_closure_test__g2 g2_closure on (g2_closure.role = p.\"obj\") where ($2 = p.\"dom\") and ($4 = p.\"act\")";
        assert!(
            !allowed_query.reads_keys
                && !sql.contains("keys")
                && !sql.contains(" as (")
                && !sql.contains(" except ")
                // The rules that allow, but for the keys a rule denies; or the empty rule.
                && sql.starts_with(&format!("select g2_closure.member as \"r_obj\" {matched} and p.\"eft\" = 'allow' and (g2_closure.member) not in (select g2_closure.member as \"r_obj\" {matched} and p.\"eft\" = 'deny') union all select g2_closure.member as \"r_obj\" from (select where not exists (select 1 from pgcasbin.rule_test__p)) no_rules join "))
                && sql.ends_with(" join pgcasbin._role_closure_test__g2 g2_closure on (g2_closure.role = '') where ($2 = '') and ($4 = '')"),
            "{sql}"
        );
        // An action that is not '' never matches the empty rule: one select is left.
        let action: FieldSet = std::iter::once(3).collect();
        let sql = model
            .allowed_query(Context::default(), check(object, action))
            .sql;
        assert!(
            !sql.contains("no_rules") && !sql.contains(" union all "),
            "{sql}"
        );
        // A domain that is a key has no column to be read from.
        let subject_and_domain: FieldSet = [0, 1].into_iter().collect();
        assert!(
            model
                .allowed_query(
                    Context::default(),
                    check(subject_and_domain, FieldSet::default())
                )
                .reads_keys
        );
        // Deny-override allows the keys no rule denies: the rules give those denied.
        let conf = RBAC_DOM.replace("some(where (p.eft == allow)) && ", "");
        let deny_override = compile(&conf, 10, None).unwrap();
        let denied_query =
            deny_override.allowed_query(Context::default(), check(object, FieldSet::default()));
        assert!(
            denied_query.selects_denied
                && !denied_query.reads_keys
                && *denied_query.sql
                    == format!(
                        "select g2_closure.member as \"r_obj\" {matched} and p.\"eft\" = 'deny'"
                    ),
            "{sql}",
            sql = denied_query.sql
        );
        // A key with no column to be read from is decided among the keys.
        let among_keys = deny_override.allowed_query(
            Context::default(),
            check(subject_and_domain, FieldSet::default()),
        );
        assert!(among_keys.reads_keys && !among_keys.selects_denied);
    }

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
