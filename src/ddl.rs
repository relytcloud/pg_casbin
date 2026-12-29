//! SQL for a model's objects: table names, and the statements that create and drop its rule
//! tables, read-only adapter views and the tables derived from them (with indexes, statistics and
//! change triggers). The derived tables and keeping them current are in `roles`; their names start
//! with `_`, as they are not for users to write.

use crate::EXTSCHEMA;
use crate::matcher::{self, Bound, FieldSet, Operand, equality, key_match_call};
use crate::model::{Field, Key, MAX_RULE_COLUMNS, Matcher, Model, PType};
use crate::pg::Quote;
use crate::roles::{DerivedKind, DerivedTable};
use itertools::Itertools;
use rhai::Expr;
use std::collections::HashMap;
use std::fmt;
use strum::IntoEnumIterator;

impl Model {
    /// `pgcasbin.rule_{name}`, the view of the model's rules in Casbin's SQL adapter layout.
    const fn rule_view(&self) -> impl fmt::Display + '_ {
        fmt::from_fn(|f| write!(f, "{EXTSCHEMA}.rule_{name}", name = self.name))
    }

    /// `pgcasbin.rule_{name}__{ptype}`, the rules of one rule type.
    pub fn rule_table(&self, ptype: impl Into<PType>) -> impl fmt::Display + '_ {
        let relname = self.rule_relname(ptype);
        fmt::from_fn(move |f| write!(f, "{EXTSCHEMA}.{relname}"))
    }

    /// `rule_{name}__{ptype}`, `rule_table` without the schema.
    fn rule_relname(&self, ptype: impl Into<PType>) -> impl fmt::Display + '_ {
        let ptype = ptype.into();
        fmt::from_fn(move |f| write!(f, "rule_{name}__{ptype}", name = self.name))
    }

    /// The domain column of role definition `gtype`'s tables, qualified by `alias`: `alias.dom`,
    /// or '' if it has no domain, as these tables then have no domain column.
    pub fn dom_column(&self, gtype: Key<'g'>, alias: &str) -> String {
        if self.has_domain(gtype) {
            format!("{alias}.dom")
        } else {
            "''::text".to_owned()
        }
    }

    /// The columns of rule type `ptype`'s fields, quoted: `"sub", "obj", "act"`.
    pub fn field_columns(&self, ptype: impl Into<PType>) -> Vec<String> {
        self.field_names(ptype)
            .expect("listed rule type")
            .iter()
            .map(|f| f.quote_ident())
            .collect()
    }

    /// The position of the priority field among rule type `ptype`'s fields, if it has one. Its
    /// column is a bigint; the others are text.
    pub fn priority_position(&self, ptype: impl Into<PType>) -> Option<usize> {
        match ptype.into() {
            PType::P(p) => self.policies[p]
                .iter()
                .position(|field| *field == Field::Priority),
            PType::G(_) => None,
        }
    }

    /// The primary key of rule type `ptype`'s table: its fields in order, but a role definition's
    /// domain before the role, as closure updates look a member's links up in a domain.
    pub fn primary_key_columns(&self, ptype: impl Into<PType>) -> String {
        match ptype.into() {
            PType::G(gtype) if self.has_domain(gtype) => "member, dom, role".to_owned(),
            ptype => self.field_columns(ptype).join(", "),
        }
    }

    /// Creates the model's rule tables, their change triggers, its adapter view and materialized
    /// tables. The rule tables are pgcasbin_admin's; the others stay with their creator.
    pub fn create_stmt_iter(&self) -> impl Iterator<Item = String> {
        self.ptypes()
            .flat_map(|ptype| self.create_rule_table_stmt_iter(ptype))
            .chain(std::iter::once_with(|| self.create_view_stmt()))
            .chain(self.derived_table_iter().map(DerivedTable::create_stmt))
    }

    /// Creates the rule table of rule type `ptype` and its change triggers, as pgcasbin_admin's.
    pub fn create_rule_table_stmt_iter(&self, ptype: PType) -> impl Iterator<Item = String> + '_ {
        gen move {
            let rule_table = self.rule_table(ptype);
            let priority = self.priority_position(ptype);
            // Fields default to '', as Casbin's adapters store missing ones.
            let field_defs = self
                .field_columns(ptype)
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    if Some(i) == priority {
                        format!(
                            "{c} bigint NOT NULL DEFAULT {last}",
                            last = Field::LAST_PRIORITY
                        )
                    } else {
                        format!("{c} text NOT NULL DEFAULT ''")
                    }
                })
                .join(", ");
            let extra_column_defs = self
                .extra_columns
                .get(&ptype)
                .map_or_else(String::new, |c| format!("{c},"));
            let link_constraints = match ptype {
                PType::G(gtype) => self
                    .link_constraints(gtype)
                    .iter()
                    .map(|(name, definition)| format!("CONSTRAINT {name} {definition},"))
                    .join(" "),
                PType::P(_) => String::new(),
            };
            yield format!(
                "CREATE TABLE {rule_table} (
                    id bigint NOT NULL DEFAULT pg_catalog.nextval('{EXTSCHEMA}._rule_id_seq'),
                    {field_defs},
                    {extra_column_defs}
                    {link_constraints}
                    PRIMARY KEY ({primary_key})
                )",
                primary_key = self.primary_key_columns(ptype)
            );
            for stmt in self.create_trigger_stmt_iter(ptype) {
                yield stmt;
            }
            yield format!("ALTER TABLE {rule_table} OWNER TO pgcasbin_admin");
        }
    }

    /// Adds the reflexive closure rows of value '' to a new model's materialized tables.
    pub fn seed_stmt_iter(&self) -> impl Iterator<Item = String> {
        self.role_keys().filter_map(|gtype| {
            let values_query = self.self_values_query(gtype)?;
            Some(self.reflexive_insert_stmt(gtype, &values_query))
        })
    }

    /// The table constraints of role definition `gtype`'s links, by name. Those of a tree: one role
    /// per member in each domain, no self link, and no link in the wildcard domain; longer cycles
    /// are rejected by the closure.
    pub fn link_constraints(&self, gtype: Key<'g'>) -> Vec<(String, String)> {
        if !self.is_tree(gtype) {
            return Vec::new();
        }
        let one_role = if self.has_domain(gtype) {
            "dom, member"
        } else {
            "member"
        };
        let no_wildcard = self.wildcard(gtype).map(|wildcard| {
            (
                "no_wildcard".to_owned(),
                format!(
                    "CHECK (dom <> {wildcard})",
                    wildcard = wildcard.quote_literal()
                ),
            )
        });
        [
            (
                format!("rule_{name}__{gtype}_unique_parent", name = self.name),
                format!("UNIQUE ({one_role})"),
            ),
            ("acyclic".to_owned(), "CHECK (member <> role)".to_owned()),
        ]
        .into_iter()
        .chain(no_wildcard)
        .collect()
    }

    /// Creates the change triggers of rule type `ptype`'s table, which keep the derived tables
    /// current. One per event: Postgres allows transition tables only on such triggers.
    fn create_trigger_stmt_iter(&self, ptype: PType) -> impl Iterator<Item = String> + use<'_> {
        let rule_table = self.rule_table(ptype);
        let (model, ptype) = (self.name.quote_literal(), ptype.to_string().quote_literal());
        [
            ("INSERT", "REFERENCING NEW TABLE AS new_rows"),
            (
                "UPDATE",
                "REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows",
            ),
            ("DELETE", "REFERENCING OLD TABLE AS old_rows"),
            ("TRUNCATE", ""),
        ]
        .into_iter()
        .map(move |(event, transition_tables)| {
            let trigger = format!("rule_{event}", event = event.to_lowercase());
            format!(
                "CREATE TRIGGER {trigger}
                AFTER {event} ON {rule_table} {transition_tables}
                FOR EACH STATEMENT EXECUTE FUNCTION {EXTSCHEMA}._rule_changed({model}, {ptype})"
            )
        })
    }

    /// Creates or replaces view `rule_view`: id, ptype and the fields as v0..v5, '' where a
    /// rule type has fewer.
    pub fn create_view_stmt(&self) -> String {
        let rule_selects = self
            .ptypes()
            .map(|ptype| {
                let field_columns = self.field_columns(ptype);
                let adapter_columns = (0..MAX_RULE_COLUMNS)
                    .map(|i| {
                        let column = field_columns.get(i).map_or("''", String::as_str);
                        format!("{column}::text AS v{i}")
                    })
                    .join(", ");
                format!(
                    "SELECT id, {ptype}::text AS ptype, {adapter_columns} FROM {rule_table}",
                    ptype = ptype.to_string().quote_literal(),
                    rule_table = self.rule_table(ptype)
                )
            })
            .join(" UNION ALL ");
        format!(
            "CREATE OR REPLACE VIEW {rule_view} AS {rule_selects}",
            rule_view = self.rule_view()
        )
    }

    /// Creates optional indexes and extended statistics that make enforcement fast, named
    /// `<table>_casbin<n>` so that refresh_model can tell them from the user's.
    pub fn create_suggested_index_stmt_iter(&self) -> impl Iterator<Item = String> {
        // Matchers comparing the same fields need the same indexes.
        let policy_indexes = self.matchers.iter().flat_map(|m| self.policy_index_iter(m));
        // Closure tables are keyed by member; checks also look members up by role. Members of a
        // leafy definition reach its closure through their links, which reverse lookups find by
        // role, as path updates find children. Paths are found by the nodes they hold.
        let role_indexes = self.role_keys().flat_map(|gtype| {
            [
                Suggested::Closure(gtype, ClosureKind::Index),
                Suggested::Closure(gtype, ClosureKind::Statistics),
            ]
            .into_iter()
            .chain(
                self.has_domain(gtype)
                    .then_some(Suggested::Closure(gtype, ClosureKind::MemberRole)),
            )
            .chain((self.is_leafy(gtype) || self.is_deep(gtype)).then_some(Suggested::Links(gtype)))
            .chain(self.is_deep(gtype).then_some(Suggested::Paths(gtype)))
        });
        policy_indexes
            .chain(role_indexes)
            .unique()
            .scan(HashMap::new(), |counts, suggested| {
                let n = counts.entry(suggested.table()).or_insert(0);
                *n += 1;
                Some(suggested.create_stmt(self, *n))
            })
    }

    /// Indexes and statistics on the rules of the policy definition `m` reads, over the columns it
    /// compares with the request.
    fn policy_index_iter(&self, m: &Matcher) -> impl Iterator<Item = Suggested> {
        gen move {
            let Some(p) = m.p else {
                return;
            };
            let bound = self.bound(m);
            let comparisons = bound.request_comparisons(&m.root).collect_vec();
            let columns: FieldSet = comparisons.iter().map(|&(column, _)| column).collect();
            // An index serves a query shape whose constant columns lead it: they narrow the rules
            // whichever side of the join drives. One per shape hinted, or else one led by each
            // column, as any request field may be the one that varies.
            let leading_columns: Vec<FieldSet> = match m.r.and_then(|r| self.request_shapes.get(&r))
            {
                Some(shapes) => shapes
                    .iter()
                    .map(|varying_fields| {
                        let varying = comparisons
                            .iter()
                            .filter(|(_, field)| field.is_some_and(|f| varying_fields.contains(f)))
                            .map(|&(column, _)| column)
                            .collect();
                        columns - varying
                    })
                    .collect(),
                None => columns
                    .iter()
                    .map(|lead| std::iter::once(lead).collect())
                    .collect(),
            };
            // The primary key, on the fields in order, serves the index over the first fields in
            // order.
            let primary_key_prefix = columns.iter().eq(0..columns.iter().count());
            for leading in leading_columns {
                let index = BoundKind::index(columns, leading);
                if !(primary_key_prefix && index == BoundKind::index(columns, columns)) {
                    yield Suggested::Bound(p, columns, index);
                }
            }
            if columns.iter().count() > 1 {
                yield Suggested::Bound(p, columns, BoundKind::Statistics);
            }
            // A pattern with `*` matches keys no index finds it by, so every check reads the
            // rules that have one, few among a subject's many.
            for pattern in bound.pattern_columns(&m.root).iter() {
                yield Suggested::Bound(p, columns, BoundKind::Patterns { pattern });
            }
        }
    }

    /// A query selecting the statement that drops the indexes and extended statistics
    /// `create_suggested_index_stmt_iter` made on the model's tables, NULL if there are none.
    pub fn drop_suggested_indexes_query(&self) -> String {
        let tables = Self::tables_query(&self.name, "oid");
        let suggested = format!("'{suffix}[0-9]+$'", suffix = Suggested::SUFFIX);
        format!(
            "SELECT pg_catalog.string_agg(stmt, '; ') FROM (
                SELECT pg_catalog.format('DROP INDEX %s', i.indexrelid::pg_catalog.regclass)
                FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid
                WHERE i.indrelid IN ({tables}) AND c.relname ~ {suggested}
                UNION ALL
                SELECT pg_catalog.format('DROP STATISTICS %s.%I', s.stxnamespace::pg_catalog.regnamespace, s.stxname)
                FROM pg_catalog.pg_statistic_ext s
                WHERE s.stxrelid IN ({tables}) AND s.stxname ~ {suggested}
            ) drops(stmt)"
        )
    }

    /// A query selecting `column` of pg_class for the tables of model `name`, found by name only,
    /// so that a model an older pg_casbin compiled stays droppable.
    pub fn tables_query(model: &str, column: &str) -> String {
        let name_filters = std::iter::once("rule")
            .chain(
                DerivedKind::iter()
                    .filter(|&kind| kind != DerivedKind::SubjectLevel)
                    .map(<&str>::from),
            )
            .map(|t| {
                let prefix = format!("{t}_{model}__").quote_literal();
                format!("pg_catalog.starts_with(relname, {prefix})")
            })
            .join(" OR ");
        format!(
            "SELECT {column} FROM pg_catalog.pg_class
            WHERE relnamespace = {schema}::pg_catalog.regnamespace AND relkind = 'r'
            AND ({name_filters} OR relname = {subject_level_table})",
            schema = EXTSCHEMA.quote_literal(),
            subject_level_table = format!(
                "{prefix}_{model}",
                prefix = <&str>::from(DerivedKind::SubjectLevel)
            )
            .quote_literal()
        )
    }

    /// A query selecting the statements that grant the tables and views of model `name` to the
    /// roles of pgcasbin: all of them for reading, the rule tables for writing. NULL before the
    /// upgrade to 0.5.0 creates the roles, which then grants them.
    pub fn grant_stmt_query(model: &str) -> String {
        format!(
            "SELECT 'GRANT SELECT ON {EXTSCHEMA}.rule_{model}, {EXTSCHEMA}.rule TO pgcasbin_reader; '
                || pg_catalog.string_agg(pg_catalog.format(
                    CASE WHEN pg_catalog.starts_with(relname, 'rule_')
                        THEN 'GRANT SELECT ON %1$s TO pgcasbin_reader;
                            GRANT INSERT, UPDATE, DELETE, TRUNCATE ON %1$s TO pgcasbin_writer'
                        ELSE 'GRANT SELECT ON %1$s TO pgcasbin_reader'
                    END, oid::pg_catalog.regclass), '; ')
            FROM ({tables}) model_table
            WHERE pg_catalog.to_regrole('pgcasbin_writer') IS NOT NULL",
            tables = Self::tables_query(model, "oid, relname")
        )
    }

    /// A query selecting the statement that creates or replaces view pgcasbin.rule, every model's
    /// rules in Casbin's SQL adapter layout, over the views of the models in pgcasbin.model.
    pub fn create_rule_view_query() -> String {
        let empty_select = "SELECT NULL::bigint AS id, NULL::text AS model, NULL::text AS ptype, \
            NULL::text AS v0, NULL::text AS v1, NULL::text AS v2, \
            NULL::text AS v3, NULL::text AS v4, NULL::text AS v5 WHERE false";
        format!(
            "SELECT 'CREATE OR REPLACE VIEW {EXTSCHEMA}.rule AS ' || pg_catalog.concat_ws(' UNION ALL ',
                pg_catalog.string_agg(pg_catalog.format(
                    'SELECT id, %L::text AS model, ptype, v0, v1, v2, v3, v4, v5 FROM {EXTSCHEMA}.%I',
                    m.name, 'rule_' || m.name
                ), ' UNION ALL ' ORDER BY m.name),
                {empty_select})
            FROM {EXTSCHEMA}.model m",
            empty_select = empty_select.quote_literal()
        )
    }
}

impl Bound<'_> {
    /// Rule columns that are the pattern of a `keyMatch` of a request field.
    fn pattern_columns(&self, root: &Expr) -> FieldSet {
        matcher::walk(root)
            .filter_map(|e| {
                let (key, pattern) = key_match_call(e)?;
                match (self.resolve(key)?, self.resolve(pattern)?) {
                    (Operand::R(_), Operand::P(pattern)) => Some(pattern),
                    _ => None,
                }
            })
            .collect()
    }

    /// Rule columns compared with request fields, each with the field, None for a literal: by
    /// `==`, as `p.x == r.x || p.x == "*"`, or as the rule side of a role call whose other side is
    /// a request field or literal.
    fn request_comparisons(&self, root: &Expr) -> impl Iterator<Item = (usize, Option<usize>)> {
        fn both_ways<'e>(
            pair: Option<(Operand<'e>, Operand<'e>)>,
        ) -> impl Iterator<Item = (Operand<'e>, Operand<'e>)> {
            pair.into_iter()
                .flat_map(|(left, right)| [(left, right), (right, left)])
        }
        let with_request = |&(_, other): &(Operand, Operand)| matches!(other, Operand::R(_));
        matcher::walk(root)
            .flat_map(move |e| {
                let compared = equality(e)
                    .and_then(|(left, right)| Some((self.resolve(left)?, self.resolve(right)?)));
                let any_of = match e {
                    Expr::Or(terms, _) => self.any_of(terms),
                    _ => None,
                }
                .into_iter()
                .flat_map(|(column, values)| values.map(move |value| (column, value)));
                let role_args = match e {
                    Expr::FnCall(call, _)
                        if call.op_token.is_none()
                            && call
                                .name
                                .parse()
                                .is_ok_and(|g| self.model.role(g).is_some()) =>
                    {
                        call.args
                            .iter()
                            .take(2)
                            .collect_tuple()
                            .and_then(|(member, role)| {
                                Some((self.resolve(member)?, self.resolve(role)?))
                            })
                    }
                    _ => None,
                };
                both_ways(compared)
                    .chain(any_of)
                    .filter(with_request)
                    .chain(both_ways(role_args))
            })
            .filter_map(|comparison| match comparison {
                (Operand::P(column), Operand::R(field)) => Some((column, Some(field))),
                (Operand::P(column), Operand::Literal(_)) => Some((column, None)),
                _ => None,
            })
    }
}

/// An optional object that makes enforcement fast, named `<table>_casbin<n>`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Suggested {
    /// On policy `p`'s rules, over the field columns its matchers compare with the request.
    Bound(Key<'p'>, FieldSet, BoundKind),
    /// On the closure of `g`.
    Closure(Key<'g'>, ClosureKind),
    /// An index on the links of leafy or deep `g`, by role.
    Links(Key<'g'>),
    /// A GIN index on the paths of deep `g`.
    Paths(Key<'g'>),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum BoundKind {
    /// Led by fields `leading`, then the others, each in field order.
    Index {
        leading: FieldSet,
    },
    Statistics,
    /// The rules whose field `pattern` has a `*`, by the other fields.
    Patterns {
        pattern: usize,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum ClosureKind {
    /// By role.
    Index,
    /// Over the key.
    Statistics,
    /// By member and role, whatever the domain, which the key has between them.
    MemberRole,
}

impl BoundKind {
    /// The index on `columns` led by `leading`, which is all of them where that gives the same
    /// order, so that equal indexes compare equal.
    fn index(columns: FieldSet, leading: FieldSet) -> Self {
        let in_field_order = leading.iter().last() < (columns - leading).iter().next();
        Self::Index {
            leading: if in_field_order { columns } else { leading },
        }
    }
}

impl Suggested {
    /// Suffix of their names, numbered: `rule_docs__p_casbin1`. refresh_model re-creates these
    /// and keeps the others.
    const SUFFIX: &str = "_casbin";

    /// The table it is on: a derived one of a kind, or None for a rule table.
    fn table(self) -> (Option<DerivedKind>, PType) {
        match self {
            Self::Bound(p, ..) => (None, PType::P(p)),
            Self::Links(g) => (None, PType::G(g)),
            Self::Closure(g, _) => (Some(DerivedKind::Closure), PType::G(g)),
            Self::Paths(g) => (Some(DerivedKind::Path), PType::G(g)),
        }
    }

    /// Creates it as the `n`th suggested object on its table.
    fn create_stmt(self, model: &Model, n: usize) -> String {
        let relname = match self {
            Self::Bound(p, ..) => model.rule_relname(p).to_string(),
            Self::Links(g) => model.rule_relname(g).to_string(),
            Self::Closure(g, _) => DerivedTable::Closure(model, g).relname().to_string(),
            Self::Paths(g) => DerivedTable::Path(model, g).relname().to_string(),
        };
        let name = format!("{relname}{suffix}{n}", suffix = Self::SUFFIX);
        let table = format!("{EXTSCHEMA}.{relname}");
        match self {
            Self::Bound(p, columns, kind) => {
                let fields = model.field_columns(p);
                let column = |i: usize| &fields[i];
                match kind {
                    BoundKind::Index { leading } => format!(
                        "CREATE INDEX {name} ON {table} ({columns})",
                        columns = leading
                            .iter()
                            .chain((columns - leading).iter())
                            .map(column)
                            .format(", ")
                    ),
                    BoundKind::Statistics => format!(
                        "CREATE STATISTICS {EXTSCHEMA}.{name} ON {columns} FROM {table}",
                        columns = columns.iter().map(column).format(", ")
                    ),
                    BoundKind::Patterns { pattern } => format!(
                        "CREATE INDEX {name} ON {table} ({columns}) \
                         WHERE strpos({pattern}, '*') > 0",
                        columns = columns
                            .remove(pattern)
                            .iter()
                            .chain([pattern])
                            .map(column)
                            .format(", "),
                        pattern = column(pattern)
                    ),
                }
            }
            Self::Closure(g, kind) => {
                let has_domain = model.has_domain(g);
                match kind {
                    ClosureKind::Index => format!(
                        "CREATE INDEX {name} ON {table} ({columns})",
                        columns = if has_domain {
                            "role, dom, member"
                        } else {
                            "role, member"
                        }
                    ),
                    ClosureKind::MemberRole => {
                        format!("CREATE INDEX {name} ON {table} (member, role)")
                    }
                    ClosureKind::Statistics => format!(
                        "CREATE STATISTICS {EXTSCHEMA}.{name} ON {columns} FROM {table}",
                        columns = if has_domain {
                            "dom, member, role"
                        } else {
                            "member, role"
                        }
                    ),
                }
            }
            Self::Links(g) => format!(
                "CREATE INDEX {name} ON {table} ({columns})",
                columns = if model.has_domain(g) {
                    "role, dom"
                } else {
                    "role"
                }
            ),
            Self::Paths(_) => format!("CREATE INDEX {name} ON {table} USING gin (path)"),
        }
    }
}
