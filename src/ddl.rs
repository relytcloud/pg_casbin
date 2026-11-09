//! SQL for a model's objects: table names, and the statements that create and drop its rule
//! tables, read-only adapter views and the tables derived from them (with indexes, statistics and
//! change triggers). Keeping the derived tables current is in `ivm`; their names start with `_`, as
//! they are not for users to write.

use crate::EXTSCHEMA;
use crate::matcher::{self, Bound, Operand, equality};
use crate::model::{Key, MAX_RULE_COLUMNS, Matcher, Model, PType, RoleDefinition};
use crate::pg::Quote;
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
        format!("{EXTSCHEMA}.rule_{}", self.name)
    }

    /// `pgcasbin.rule_{name}__{ptype}`, the rules of one rule type.
    #[inline]
    pub fn rule_table(&self, ptype: impl Into<PType>) -> String {
        format!("{EXTSCHEMA}.rule_{}__{}", self.name, ptype.into())
    }

    /// `pgcasbin._role_closure_{name}__{gtype}`, the transitive closure of one role definition.
    #[inline]
    pub fn closure_table(&self, gtype: Key<'g'>) -> String {
        format!("{EXTSCHEMA}._role_closure_{}__{gtype}", self.name)
    }

    /// The anchors of leafy role definition `gtype`'s members, as a FROM item with columns member,
    /// anchor and, with a domain, dom: each link from a member to its role, and the closure's
    /// depth-0 rows, which every role and every value of a reflexive column has. A member reaches
    /// what its anchors reach in the closure, which holds rows of roles only. The planner joins the
    /// union as its two tables, by index on either side.
    pub fn anchor_source(&self, gtype: Key<'g'>) -> String {
        let (link_dom, self_dom) = if self.role(gtype).is_some_and(RoleDefinition::has_domain) {
            (", l.dom", ", s.dom")
        } else {
            ("", "")
        };
        let links = self.rule_table(gtype);
        // A deep tree's nodes reach their own paths.
        if self.is_deep(gtype) {
            return format!(
                "(SELECT l.member, l.role AS anchor{link_dom} FROM {links} l WHERE l.member <> l.role
                UNION ALL SELECT s.member, s.member{self_dom} FROM {paths} s)",
                paths = self.path_table(gtype)
            );
        }
        format!(
            "(SELECT l.member, l.role AS anchor{link_dom} FROM {links} l WHERE l.member <> l.role
            UNION ALL SELECT s.member, s.role{self_dom} FROM {closure} s WHERE s.depth = 0)",
            closure = self.closure_table(gtype)
        )
    }

    /// `pgcasbin._role_node_{name}__{gtype}`, the lockable nodes of one role definition.
    #[inline]
    pub fn node_table(&self, gtype: Key<'g'>) -> String {
        format!("{EXTSCHEMA}._role_node_{}__{gtype}", self.name)
    }

    /// `pgcasbin._subject_level_{name}`, the level of each subject of role definition g.
    #[inline]
    pub fn subject_level_table(&self) -> String {
        format!("{EXTSCHEMA}._subject_level_{}", self.name)
    }

    /// The domain column of role definition `gtype`'s tables, qualified by `alias`: `alias.dom`,
    /// or '' if it has no domain, as these tables then have no domain column.
    pub fn dom_column(&self, gtype: Key<'g'>, alias: &str) -> String {
        if self.role(gtype).is_some_and(RoleDefinition::has_domain) {
            format!("{alias}.dom")
        } else {
            "''::text".to_owned()
        }
    }

    /// The key of role definition `gtype`'s closure table: `member, dom, role`, without dom if it
    /// has no domain.
    pub fn closure_key_columns(&self, gtype: Key<'g'>) -> &'static str {
        if self.role(gtype).is_some_and(RoleDefinition::has_domain) {
            "member, dom, role"
        } else {
            "member, role"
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
    /// tables, with the reflexive closure rows of value ''.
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
        .chain(self.role_types().filter_map(|(gtype, _)| {
            let values_query = self.self_values_query(gtype)?;
            Some(if self.is_deep(gtype) {
                self.path_reflexive_insert_stmt(gtype, &values_query)
            } else {
                self.reflexive_insert_stmt(gtype, &values_query)
            })
        }))
    }

    /// The table constraints of role definition `gtype`'s links as a tree, each followed by a
    /// comma: one role per member in each domain, no self link, and no link in the wildcard
    /// domain. A longer cycle makes a member its own role in the closure, whose check `acyclic`
    /// rejects it. Constraint names are per table, but the unique one names an index, which is
    /// per schema.
    fn tree_constraint_defs(&self, gtype: Key<'g'>) -> String {
        let one_role = if self.role(gtype).is_some_and(RoleDefinition::has_domain) {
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
            defs += &format!(" CONSTRAINT no_wildcard CHECK (dom <> {}),", w.quoted());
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
            let trigger = format!("rule_{}", event.to_lowercase());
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
            for i in 0..bound_columns.len() {
                let rest = bound_columns
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| *j != i)
                    .map(|(_, c)| c);
                let index_columns: Vec<&String> =
                    std::iter::once(&bound_columns[i]).chain(rest).collect();
                let covered = primary_key
                    .iter()
                    .take(index_columns.len())
                    .eq(index_columns.iter().copied());
                if !covered {
                    yield (
                        policy_table.clone(),
                        Suggested::Index,
                        index_columns.iter().join(", "),
                    );
                }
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

    /// A query listing the statements that drop the indexes and extended statistics
    /// `create_suggested_index_stmt_iter` made on the model's tables.
    pub fn drop_suggested_index_stmts_query(&self) -> String {
        let tables = Self::tables_query(&self.name, "oid");
        let suggested = format!("'{SUGGESTED_SUFFIX}[0-9]+$'");
        format!(
            "SELECT pg_catalog.format('DROP INDEX %s', i.indexrelid::pg_catalog.regclass)
            FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid
            WHERE i.indrelid IN ({tables}) AND c.relname ~ {suggested}
            UNION ALL
            SELECT pg_catalog.format('DROP STATISTICS %s.%I', s.stxnamespace::pg_catalog.regnamespace, s.stxname)
            FROM pg_catalog.pg_statistic_ext s
            WHERE s.stxrelid IN ({tables}) AND s.stxname ~ {suggested}"
        )
    }

    /// A query selecting `column` of pg_class for the tables of model `name`: its rule tables and
    /// the tables derived from them, found by name. Takes only the name: a model compiled by an
    /// older pg_casbin cannot be loaded, yet must stay droppable. `rule_{name}__` starts no other
    /// model's names, as model names have no `__`.
    pub fn tables_query(model: &str, column: &str) -> String {
        let name_filters = ["rule", "_role_closure", "_role_node", "_role_path"]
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
            subject_level_table = format!("_subject_level_{model}").quoted()
        )
    }

    /// Creates or replaces view pgcasbin.rule, every model's rules in Casbin's SQL adapter layout,
    /// over the views of `models`.
    pub fn create_rule_view_stmt(models: &[String]) -> String {
        let rule_selects = models
            .iter()
            .map(|m| {
                format!(
                    "SELECT id, {model}::text AS model, ptype, v0, v1, v2, v3, v4, v5 FROM {EXTSCHEMA}.rule_{m}",
                    model = m.quoted()
                )
            })
            .chain(std::iter::once(
                "SELECT NULL::bigint AS id, NULL::text AS model, NULL::text AS ptype, \
                 NULL::text AS v0, NULL::text AS v1, NULL::text AS v2, \
                 NULL::text AS v3, NULL::text AS v4, NULL::text AS v5 WHERE false"
                    .to_owned(),
            ))
            .join(" UNION ALL ");
        format!("CREATE OR REPLACE VIEW {EXTSCHEMA}.rule AS {rule_selects}")
    }

    /// Whether member $1 reaches role $2 through role definition `gtype` in domain $3 or $4: by
    /// at least one link, so not by the closure's depth-0 rows alone.
    pub fn has_link_query(&self, gtype: Key<'g'>) -> String {
        if self.is_deep(gtype) {
            return self.path_has_link_query(gtype);
        }
        let closure_table = self.closure_table(gtype);
        let closure_dom = self.dom_column(gtype, "c");
        if !self.is_leafy(gtype) {
            return format!(
                "SELECT EXISTS (
                    SELECT 1 FROM {closure_table} c
                    WHERE c.member = $1 AND c.role = $2 AND {closure_dom} IN ($3, $4)
                )"
            );
        }
        // Through an anchor: its own link, then a role's rows, its depth-0 one included.
        let anchor_dom = self.dom_column(gtype, "a");
        format!(
            "SELECT EXISTS (
                SELECT 1 FROM {anchors} a, {closure_table} c
                WHERE a.member = $1 AND c.member = a.anchor AND c.role = $2
                AND CASE WHEN a.member = a.anchor THEN c.depth > 0 AND {closure_dom} IN ($3, $4)
                    ELSE {anchor_dom} IN ($3, $4) AND (c.depth = 0 OR {closure_dom} IN ($3, $4))
                        AND c.depth < {max} END
            )",
            anchors = self.anchor_source(gtype),
            max = self.max_hierarchy_level
        )
    }
}

impl Bound<'_> {
    /// Rule columns compared with request fields: by `==`, as `p.x == r.x || p.x == "*"`, or as
    /// the rule side of a role call whose other side is a request field or literal.
    fn bound_columns(&self, root: &Expr) -> Vec<String> {
        let mut cols: Vec<usize> = vec![];
        let mut add_column = |o: Option<Operand>| {
            if let Some(Operand::P(i)) = o
                && !cols.contains(&i)
            {
                cols.push(i);
            }
        };
        let is_request = |o: &Option<Operand>| matches!(o, Some(Operand::R(_)));
        matcher::walk(root, &mut |e| {
            if let Some((l, r)) = equality(e) {
                let (l, r) = (self.resolve(l), self.resolve(r));
                if is_request(&r) {
                    add_column(l);
                }
                if is_request(&l) {
                    add_column(r);
                }
            }
            if let Expr::Or(xs, _) = e
                && let Some((col, values)) = self.any_of(xs)
                && values.iter().any(|v| matches!(v, Operand::R(_)))
            {
                add_column(Some(col));
            }
            let role_args = match e {
                Expr::FnCall(f, _)
                    if f.op_token.is_none()
                        && f.name.parse().is_ok_and(|g| self.model.role(g).is_some()) =>
                {
                    Some(&f.args)
                }
                _ => None,
            };
            if let Some(args) = role_args {
                let ops: Vec<Option<Operand>> =
                    args.iter().take(2).map(|a| self.resolve(a)).collect();
                let fixed =
                    |o: &Option<Operand>| matches!(o, Some(Operand::R(_) | Operand::Lit(_)));
                if fixed(&ops[0]) {
                    add_column(ops[1]);
                }
                if fixed(&ops[1]) {
                    add_column(ops[0]);
                }
            }
        });
        let fields = &self.model.policies[self.p.expect("reads p fields")];
        cols.into_iter()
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
