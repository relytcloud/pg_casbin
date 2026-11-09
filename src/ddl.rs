//! SQL for a model's objects: table names, and the statements that create and drop its rule
//! tables, read-only adapter views and the tables derived from them (with indexes, statistics and
//! change triggers). The derived tables and keeping them current are in `roles`; their names start
//! with `_`, as they are not for users to write.

use crate::EXTSCHEMA;
use crate::matcher::{self, Bound, Operand, equality};
use crate::model::{Key, MAX_RULE_COLUMNS, Matcher, Model, PType};
use crate::pg::Quote;
use crate::roles::DerivedTable;
use itertools::Itertools;
use rhai::Expr;
use std::collections::HashMap;

/// Suffix of the indexes and statistics that `create_suggested_index_stmt_iter` names, numbered:
/// `rule_docs__p_casbin1`. refresh_model re-creates these and keeps the others.
const SUGGESTED_SUFFIX: &str = "_casbin";

impl Model {
    /// `pgcasbin.rule_{name}`, the view of the model's rules in Casbin's SQL adapter layout.
    #[inline]
    fn rule_view(&self) -> String {
        format!("{EXTSCHEMA}.rule_{name}", name = self.name)
    }

    /// `pgcasbin.rule_{name}__{ptype}`, the rules of one rule type.
    #[inline]
    pub fn rule_table(&self, ptype: impl Into<PType>) -> String {
        format!(
            "{EXTSCHEMA}.rule_{name}__{ptype}",
            name = self.name,
            ptype = ptype.into()
        )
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
            .map(|f| f.ident())
            .collect()
    }

    /// Creates the model's rule tables, their change triggers, its adapter view and materialized
    /// tables.
    pub fn create_stmt_iter(&self) -> impl Iterator<Item = String> {
        gen move {
            for ptype in self.ptypes() {
                let rule_table = self.rule_table(ptype);
                let field_columns = self.field_columns(ptype);
                // Fields default to '', as Casbin's adapters store missing ones.
                let field_defs = field_columns
                    .iter()
                    .map(|c| format!("{c} text NOT NULL DEFAULT ''"))
                    .join(", ");
                let extra_column_defs = self
                    .extra_columns
                    .get(&ptype)
                    .map_or_else(String::new, |c| format!("{c},"));
                let tree_constraints = match ptype {
                    PType::G(gtype) if self.is_tree(gtype) => self.tree_constraint_defs(gtype),
                    _ => String::new(),
                };
                yield format!(
                    "CREATE TABLE {rule_table} (
                        id bigint NOT NULL DEFAULT pg_catalog.nextval('{EXTSCHEMA}._rule_id_seq'),
                        {field_defs},
                        {extra_column_defs}
                        {tree_constraints}
                        PRIMARY KEY ({primary_key})
                    )",
                    primary_key = field_columns.join(", ")
                );
                for stmt in self.create_trigger_stmt_iter(ptype) {
                    yield stmt;
                }
            }
            yield self.create_view_stmt();
        }
        .chain(
            self.create_materialized_table_stmt_iter()
                .map(|(_, stmt)| stmt),
        )
    }

    /// Adds the reflexive closure rows of value '' to a new model's materialized tables.
    pub fn seed_stmt_iter(&self) -> impl Iterator<Item = String> {
        self.role_types().filter_map(|(gtype, _)| {
            let values_query = self.self_values_query(gtype)?;
            Some(self.reflexive_insert_stmt(gtype, &values_query))
        })
    }

    /// The table constraints of role definition `gtype`'s links as a tree, each followed by a
    /// comma: one role per member in each domain, no self link, and no link in the wildcard
    /// domain; longer cycles are rejected by the closure.
    fn tree_constraint_defs(&self, gtype: Key<'g'>) -> String {
        let one_role = if self.has_domain(gtype) {
            "dom, member"
        } else {
            "member"
        };
        let mut defs = format!(
            "CONSTRAINT rule_{name}__{gtype}_unique_parent UNIQUE ({one_role}),
            CONSTRAINT acyclic CHECK (member <> role),",
            name = self.name
        );
        if let Some(w) = self.wildcard(gtype) {
            defs += &format!(
                " CONSTRAINT no_wildcard CHECK (dom <> {wildcard}),",
                wildcard = w.quoted()
            );
        }
        defs
    }

    /// Creates the change triggers of rule type `ptype`'s table, which keep the derived tables
    /// current. One per event: Postgres allows transition tables only on such triggers.
    pub fn create_trigger_stmt_iter(&self, ptype: PType) -> impl Iterator<Item = String> + use<> {
        let rule_table = self.rule_table(ptype);
        let (model, ptype) = (self.name.quoted(), ptype.to_string().quoted());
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
                        let column = field_columns.get(i).map_or("''::text", String::as_str);
                        format!("{column} AS v{i}")
                    })
                    .join(", ");
                format!(
                    "SELECT id, {ptype}::text AS ptype, {adapter_columns} FROM {rule_table}",
                    ptype = ptype.to_string().quoted(),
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
        // Matchers comparing the same fields need the same indexes. Rule tables of role
        // definitions need none but for leafy ones: closure maintenance looks links up by member,
        // the leading column of their primary key.
        let policy_indexes = self.matchers.iter().flat_map(|m| self.policy_index_iter(m));
        // Closure tables are keyed by member; checks also look members up by role.
        let closure_indexes = self.role_types().flat_map(|(gtype, role)| {
            let closure_table = self.closure_table(gtype);
            let (by_role, columns) = if role.has_domain() {
                ("role, dom, member", "dom, member, role")
            } else {
                ("role, member", "member, role")
            };
            [
                (closure_table.clone(), Suggested::Index, by_role.to_owned()),
                (closure_table, Suggested::Statistics, columns.to_owned()),
            ]
        });
        // Members of a leafy definition reach its closure through their links, which reverse
        // lookups find by role, as path updates find children. Paths are found by the nodes they
        // hold.
        let anchor_indexes = self
            .role_types()
            .filter(|&(gtype, _)| self.is_leafy(gtype) || self.is_deep(gtype))
            .map(|(gtype, role)| {
                let columns = if role.has_domain() {
                    "role, dom"
                } else {
                    "role"
                };
                (self.rule_table(gtype), Suggested::Index, columns.to_owned())
            });
        let path_indexes = self
            .role_types()
            .filter(|&(gtype, _)| self.is_deep(gtype))
            .map(|(gtype, _)| {
                (
                    self.path_table(gtype),
                    Suggested::GinIndex,
                    "path".to_owned(),
                )
            });
        policy_indexes
            .chain(closure_indexes)
            .chain(anchor_indexes)
            .chain(path_indexes)
            .unique()
            .scan(HashMap::new(), |counts, (table, kind, columns)| {
                let n = counts.entry(table.clone()).or_insert(0);
                *n += 1;
                let (schema, relation) = table.split_once('.').expect("qualified name");
                let name = format!("{relation}{SUGGESTED_SUFFIX}{n}");
                Some(match kind {
                    Suggested::Index => format!("CREATE INDEX {name} ON {table} ({columns})"),
                    Suggested::GinIndex => {
                        format!("CREATE INDEX {name} ON {table} USING gin ({columns})")
                    }
                    Suggested::Statistics => {
                        format!("CREATE STATISTICS {schema}.{name} ON {columns} FROM {table}")
                    }
                })
            })
    }

    /// Indexes and statistics on the rules of the policy definition `m` reads, over the columns it
    /// compares with the request, as (table, kind, columns).
    fn policy_index_iter(&self, m: &Matcher) -> impl Iterator<Item = (String, Suggested, String)> {
        gen move {
            let Some(p) = m.p else {
                return;
            };
            let policy_table = self.rule_table(p);
            let root = matcher::parse(&m.expr).expect("compiled matcher parses");
            let bound_columns = Bound {
                model: self,
                r: m.r,
                p: m.p,
            }
            .bound_columns(&root);
            let primary_key = self.field_columns(p);
            // One index led by each bound column: whichever request field varies per row of the
            // enclosing query, the others narrow the rules, and either side of the join can drive.
            // The primary key, on the fields in order, serves one whose columns lead it.
            let indexes = bound_columns
                .iter()
                .enumerate()
                .map(|(i, lead)| {
                    std::iter::once(lead)
                        .chain(
                            bound_columns
                                .iter()
                                .enumerate()
                                .filter_map(|(j, c)| (j != i).then_some(c)),
                        )
                        .collect_vec()
                })
                .filter(|index_columns| {
                    !primary_key
                        .iter()
                        .take(index_columns.len())
                        .eq(index_columns.iter().copied())
                })
                .map(|index_columns| index_columns.iter().join(", "))
                .collect_vec();
            for index_columns in indexes {
                yield (policy_table.clone(), Suggested::Index, index_columns);
            }
            if bound_columns.len() > 1 {
                yield (
                    policy_table,
                    Suggested::Statistics,
                    bound_columns.join(", "),
                );
            }
        }
    }

    /// A query selecting the statement that drops the indexes and extended statistics
    /// `create_suggested_index_stmt_iter` made on the model's tables, NULL if there are none.
    pub fn drop_suggested_indexes_query(&self) -> String {
        let tables = Self::tables_query(&self.name, "oid");
        let suggested = format!("'{SUGGESTED_SUFFIX}[0-9]+$'");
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
            .chain(DerivedTable::PER_ROLE_DEFINITION.map(DerivedTable::prefix))
            .map(|t| {
                let prefix = format!("{t}_{model}__").quoted();
                format!("pg_catalog.starts_with(relname, {prefix})")
            })
            .join(" OR ");
        format!(
            "SELECT {column} FROM pg_catalog.pg_class
            WHERE relnamespace = {schema}::pg_catalog.regnamespace AND relkind = 'r'
            AND ({name_filters} OR relname = {subject_level_table})",
            schema = EXTSCHEMA.quoted(),
            subject_level_table = format!(
                "{prefix}_{model}",
                prefix = DerivedTable::SubjectLevel.prefix()
            )
            .quoted()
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
            empty_select = empty_select.quoted()
        )
    }
}

impl Bound<'_> {
    /// Rule columns compared with request fields: by `==`, as `p.x == r.x || p.x == "*"`, or as
    /// the rule side of a role call whose other side is a request field or literal.
    fn bound_columns(&self, root: &Expr) -> Vec<String> {
        let is_request = |o: Option<Operand>| matches!(o, Some(Operand::R(_)));
        let fixed = |o: Option<Operand>| matches!(o, Some(Operand::R(_) | Operand::Lit(_)));
        let fields = &self.model.policies[self.p.expect("reads p fields")];
        matcher::walk(root)
            .flat_map(|e| {
                let compared = equality(e).map(|(l, r)| (self.resolve(l), self.resolve(r)));
                let any_of = match e {
                    Expr::Or(xs, _) => self
                        .any_of(xs)
                        .filter(|(_, values)| values.iter().any(|v| matches!(v, Operand::R(_))))
                        .map(|(column, _)| column),
                    _ => None,
                };
                let role_args = match e {
                    Expr::FnCall(f, _)
                        if f.op_token.is_none()
                            && f.name.parse().is_ok_and(|g| self.model.role(g).is_some()) =>
                    {
                        f.args
                            .iter()
                            .take(2)
                            .map(|a| self.resolve(a))
                            .collect_tuple()
                    }
                    _ => None,
                };
                [
                    compared
                        .filter(|&(_, r)| is_request(r))
                        .and_then(|(l, _)| l),
                    compared
                        .filter(|&(l, _)| is_request(l))
                        .and_then(|(_, r)| r),
                    any_of,
                    role_args.filter(|&(m, _)| fixed(m)).and_then(|(_, r)| r),
                    role_args.filter(|&(_, r)| fixed(r)).and_then(|(m, _)| m),
                ]
            })
            .filter_map(|o| match o {
                Some(Operand::P(i)) => Some(i),
                _ => None,
            })
            .unique()
            .map(|i| fields[i].as_ref().ident())
            .collect()
    }
}

/// What `create_suggested_index_stmt_iter` creates.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Suggested {
    Index,
    /// A GIN index, for the paths of a deep tree.
    GinIndex,
    Statistics,
}
