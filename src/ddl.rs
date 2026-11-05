//! SQL for a model's objects: table names, and the statements that create and drop its rule and
//! closure partitions (with indexes, statistics and change triggers). Keeping the closures current
//! is in `ivm`.

use crate::EXTSCHEMA;
use crate::matcher::{self, Bound, Operand, equality};
use crate::model::{Matcher, Model, RULE_COLUMNS, key};
use crate::pg::Quote;
use itertools::Itertools;
use rhai::Expr;

impl Model {
    /// `pgcasbin.rule_{name}`, the model's partition of pgcasbin.rule.
    #[inline]
    fn rule_table_name(&self) -> String {
        format!("{EXTSCHEMA}.rule_{}", self.name)
    }

    /// `pgcasbin.rule_{name}__{ptype}`, the partition of `rule_table_name` for one rule type.
    #[inline]
    pub fn rule_leaf_name(&self, ptype: &str) -> String {
        format!("{EXTSCHEMA}.rule_{}__{ptype}", self.name)
    }

    /// `pgcasbin.role_closure_{name}`, the model's partition of pgcasbin.role_closure.
    #[inline]
    pub fn closure_table_name(&self) -> String {
        format!("{EXTSCHEMA}.role_closure_{}", self.name)
    }

    /// `pgcasbin.role_closure_{name}__{gtype}`, the closure of one role definition.
    #[inline]
    pub fn closure_leaf_name(&self, gtype: &str) -> String {
        format!("{EXTSCHEMA}.role_closure_{}__{gtype}", self.name)
    }

    /// `pgcasbin.role_node_{name}`, the model's partition of pgcasbin.role_node.
    #[inline]
    pub fn node_table_name(&self) -> String {
        format!("{EXTSCHEMA}.role_node_{}", self.name)
    }

    /// `pgcasbin.role_node_{name}__{gtype}`, the lockable nodes of one role definition.
    #[inline]
    pub fn node_leaf_name(&self, gtype: &str) -> String {
        format!("{EXTSCHEMA}.role_node_{}__{gtype}", self.name)
    }

    /// `pgcasbin.subject_level_{name}`, the model's partition of pgcasbin.subject_level.
    #[inline]
    pub fn subject_level_table_name(&self) -> String {
        format!("{EXTSCHEMA}.subject_level_{}", self.name)
    }

    /// Creates the model's partitions, change triggers and materialized tables, with the reflexive
    /// closure rows of value ''.
    pub fn create_sql_iter(&self) -> impl Iterator<Item = String> {
        gen move {
            let rule_table = self.rule_table_name();
            let model = self.name.quoted();
            yield format!(
                "CREATE TABLE {rule_table}
                PARTITION OF {EXTSCHEMA}.rule FOR VALUES IN ({model})
                PARTITION BY LIST (ptype)"
            );
            yield format!("ALTER TABLE {rule_table} ALTER COLUMN model SET DEFAULT {model}");
            for ptype in self.ptypes() {
                let rule_leaf = self.rule_leaf_name(&ptype);
                // Fields the rule type does not define stay '', as Casbin's adapters store them.
                let arity = self.arity(&ptype).expect("listed rule type");
                let unused_fields = if arity < RULE_COLUMNS {
                    let empty = (arity..RULE_COLUMNS)
                        .map(|i| format!("v{i} = ''"))
                        .join(" AND ");
                    format!("(CONSTRAINT unused_fields_empty CHECK ({empty}))")
                } else {
                    String::new()
                };
                let ptype = ptype.quoted();
                yield format!(
                    "CREATE TABLE {rule_leaf}
                    PARTITION OF {rule_table} {unused_fields} FOR VALUES IN ({ptype})"
                );
            }
            let rule_leaves = self.ptypes().map(|ptype| self.rule_leaf_name(&ptype));
            for table in std::iter::once(rule_table).chain(rule_leaves) {
                // One trigger per event: Postgres allows transition tables only on such triggers.
                for (event, transition_tables) in [
                    ("INSERT", "REFERENCING NEW TABLE AS new_rows"),
                    (
                        "UPDATE",
                        "REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows",
                    ),
                    ("DELETE", "REFERENCING OLD TABLE AS old_rows"),
                    ("TRUNCATE", ""),
                ] {
                    let trigger = format!("rule_{}", event.to_lowercase());
                    yield format!(
                        "CREATE TRIGGER {trigger}
                        AFTER {event} ON {table} {transition_tables}
                        FOR EACH STATEMENT EXECUTE FUNCTION {EXTSCHEMA}._rule_changed({model})"
                    );
                }
            }
        }
        .chain(
            self.create_materialized_table_sql_iter()
                .map(|(_, _, sql)| sql),
        )
        .chain(self.role_types().filter_map(|(gtype, _)| {
            let values = self.reflexive_values_sql(&gtype)?;
            Some(self.reflexive_insert_sql(&gtype, &values))
        }))
    }

    /// Creates optional indexes and extended statistics that make enforcement fast.
    pub fn create_suggested_index_sql_iter(&self) -> impl Iterator<Item = String> {
        // Matchers comparing the same fields need the same indexes.
        let policy_indexes = self
            .matchers
            .iter()
            .filter(|m| m.bindable)
            .flat_map(|m| self.policy_index_sql_iter(m))
            .unique();
        // Indexes inherited from pgcasbin.role_closure lead with its constant model/gtype columns.
        let role_indexes = self.role_types().flat_map(|(gtype, _)| {
            let role_leaf = self.rule_leaf_name(&gtype);
            let closure_leaf = self.closure_leaf_name(&gtype);
            [
                // Closure maintenance looks links up by member.
                format!("CREATE INDEX ON {role_leaf} (v0, v1, v2)"),
                format!("CREATE INDEX ON {closure_leaf} (member, dom, role)"),
                format!("CREATE INDEX ON {closure_leaf} (role, dom, member)"),
                format!("CREATE STATISTICS ON dom, member, role FROM {closure_leaf}"),
            ]
        });
        policy_indexes.chain(role_indexes)
    }

    /// Indexes and statistics on the rules of the policy definition `m` reads, over the columns it
    /// compares with the request.
    fn policy_index_sql_iter(&self, m: &Matcher) -> impl Iterator<Item = String> {
        gen move {
            let Some(p) = m.p else {
                return;
            };
            let policy_leaf = self.rule_leaf_name(&key("p", p));
            let root = matcher::parse(&m.expr).expect("compiled matcher parses");
            let bound_columns = Bound {
                model: self,
                r: m.r,
                p: m.p,
            }
            .bound_columns(&root);
            // One index led by each bound column: whichever request field varies per row of the
            // enclosing query, the others narrow the rules, and either side of the join can drive.
            for i in 0..bound_columns.len() {
                let rest = bound_columns
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| *j != i)
                    .map(|(_, c)| c.as_str());
                let index_columns = std::iter::once(bound_columns[i].as_str())
                    .chain(rest)
                    .join(", ");
                yield format!("CREATE INDEX ON {policy_leaf} ({index_columns})");
            }
            if bound_columns.len() > 1 {
                let statistics_columns = bound_columns.join(", ");
                yield format!("CREATE STATISTICS ON {statistics_columns} FROM {policy_leaf}");
            }
        }
    }

    /// A query listing the statements that drop the indexes and extended statistics
    /// `create_suggested_index_sql_iter` made on the model's partitions; those inherited from
    /// pgcasbin.rule and pgcasbin.role_closure stay.
    pub fn drop_index_sql(&self) -> String {
        let leaves = format!(
            "SELECT inhrelid FROM pg_catalog.pg_inherits WHERE inhparent IN ({}::pg_catalog.regclass, {}::pg_catalog.regclass)",
            self.rule_table_name().quoted(),
            self.closure_table_name().quoted()
        );
        format!(
            "SELECT pg_catalog.format('DROP INDEX %s', i.indexrelid::pg_catalog.regclass)
            FROM pg_catalog.pg_index i
            WHERE i.indrelid IN ({leaves})
            AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_inherits h WHERE h.inhrelid = i.indexrelid)
            UNION ALL
            SELECT pg_catalog.format('DROP STATISTICS %s.%I', s.stxnamespace::pg_catalog.regnamespace, s.stxname)
            FROM pg_catalog.pg_statistic_ext s
            WHERE s.stxrelid IN ({leaves})"
        )
    }

    /// Drops a model's partitions. Takes only the name: a model compiled by an older pg_casbin
    /// cannot be loaded, yet must stay droppable.
    pub fn drop_sql_iter(name: &str) -> impl Iterator<Item = String> {
        gen move {
            yield format!("DROP TABLE IF EXISTS {EXTSCHEMA}.rule_{name}");
            for table in ["role_closure", "role_node", "subject_level"] {
                yield format!("DROP TABLE IF EXISTS {EXTSCHEMA}.{table}_{name}");
            }
        }
    }

    /// Whether member $1 reaches role $2 through role definition `gtype` in domain $3 or $4.
    pub fn has_link_sql(&self, gtype: &str) -> String {
        let closure_leaf = self.closure_leaf_name(gtype);
        format!(
            "SELECT EXISTS (
                SELECT 1 FROM {closure_leaf}
                WHERE member = $1 AND role = $2 AND dom IN ($3, $4)
            )"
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
                    if f.op_token.is_none() && self.model.role(f.name.as_str()).is_some() =>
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
        cols.into_iter().map(|i| format!("v{i}")).collect()
    }
}
