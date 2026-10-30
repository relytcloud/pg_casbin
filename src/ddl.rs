//! SQL for a model's objects: table names, the statements that create and drop its rule and
//! closure partitions (with indexes, statistics and change triggers), and keep its role closure
//! and subject levels current.

use crate::matcher::{self, Operand, equality};
use crate::model::{Model, RoleDefinition};
use crate::pg::Quote;
use rhai::Expr;

impl Model {
    /// `casbin.rule_{name}`, the model's partition of casbin.rule.
    #[inline]
    pub fn rule_table_name(&self) -> String {
        format!("casbin.rule_{}", self.name)
    }

    /// `casbin.rule_{name}__{ptype}`, the partition of `rule_table_name` for one rule type.
    #[inline]
    pub fn rule_leaf_name(&self, ptype: &str) -> String {
        format!("casbin.rule_{}__{ptype}", self.name)
    }

    /// `casbin.role_closure_{name}`, the model's partition of casbin.role_closure.
    #[inline]
    pub fn closure_table_name(&self) -> String {
        format!("casbin.role_closure_{}", self.name)
    }

    /// `casbin.role_closure_{name}__{gtype}`, the closure of one role definition.
    #[inline]
    pub fn closure_leaf_name(&self, gtype: &str) -> String {
        format!("casbin.role_closure_{}__{gtype}", self.name)
    }

    /// Creates the model's partitions and change triggers.
    pub fn create_sql_iter(&self) -> impl Iterator<Item = String> {
        gen move {
            let rule_table = self.rule_table_name();
            let closure_table = self.closure_table_name();
            let model = self.name.quoted();
            yield format!(
                "CREATE TABLE {rule_table}
                PARTITION OF casbin.rule FOR VALUES IN ({model})
                PARTITION BY LIST (ptype)"
            );
            yield format!("ALTER TABLE {rule_table} ALTER COLUMN model SET DEFAULT {model}");
            yield format!(
                "CREATE TABLE {closure_table}
                PARTITION OF casbin.role_closure FOR VALUES IN ({model})
                PARTITION BY LIST (gtype)"
            );
            for ptype in self.ptypes() {
                let rule_leaf = self.rule_leaf_name(&ptype);
                let ptype = ptype.quoted();
                yield format!(
                    "CREATE TABLE {rule_leaf}
                    PARTITION OF {rule_table} FOR VALUES IN ({ptype})"
                );
            }
            for (gtype, _) in self.role_types() {
                let closure_leaf = self.closure_leaf_name(&gtype);
                let gtype = gtype.quoted();
                yield format!(
                    "CREATE TABLE {closure_leaf}
                    PARTITION OF {closure_table} FOR VALUES IN ({gtype})"
                );
            }
            let rule_leaves = self
                .ptypes()
                .into_iter()
                .map(|ptype| self.rule_leaf_name(&ptype));
            for table in std::iter::once(rule_table).chain(rule_leaves) {
                yield format!(
                    "CREATE TRIGGER rule_changed
                    AFTER INSERT OR UPDATE OR DELETE ON {table}
                    FOR EACH STATEMENT EXECUTE FUNCTION casbin.rule_changed({model})"
                );
                yield format!(
                    "CREATE TRIGGER rule_truncated
                    AFTER TRUNCATE ON {table}
                    FOR EACH STATEMENT EXECUTE FUNCTION casbin.rule_changed({model})"
                );
            }
        }
    }

    /// Creates the indexes and extended statistics that make enforcement fast; the model works
    /// without them.
    pub fn create_index_sql_iter(&self) -> impl Iterator<Item = String> {
        gen move {
            let policy_leaf = self.rule_leaf_name("p");
            // Rule columns compared with request fields: by `==`, as `p.x == r.x || p.x == "*"`, or as
            // the rule side of a role call whose other side is a request field or literal.
            let bound_columns: Vec<String> = {
                let root = matcher::parse(&self.matcher).expect("compiled matcher parses");
                let mut cols: Vec<usize> = vec![];
                let mut add = |o: Option<Operand>| {
                    if let Some(Operand::P(i)) = o {
                        if !cols.contains(&i) {
                            cols.push(i);
                        }
                    }
                };
                let request = |o: &Option<Operand>| matches!(o, Some(Operand::R(_)));
                matcher::walk(&root, &mut |e| {
                    if let Some((l, r)) = equality(e) {
                        let (l, r) = (self.resolve(l), self.resolve(r));
                        if request(&r) {
                            add(l.clone());
                        }
                        if request(&l) {
                            add(r);
                        }
                    }
                    if let Expr::Or(xs, _) = e {
                        if let Some((col, values)) = self.any_of(xs) {
                            if values.iter().any(|v| matches!(v, Operand::R(_))) {
                                add(Some(col));
                            }
                        }
                    }
                    let role_args = match e {
                        Expr::FnCall(f, _)
                            if f.op_token.is_none() && self.role(f.name.as_str()).is_some() =>
                        {
                            Some(&f.args)
                        }
                        _ => None,
                    };
                    if let Some(args) = role_args {
                        let ops: Vec<Option<Operand>> =
                            args.iter().take(2).map(|a| self.resolve(a)).collect();
                        let fixed = |o: &Option<Operand>| {
                            matches!(o, Some(Operand::R(_) | Operand::Lit(_)))
                        };
                        if fixed(&ops[0]) {
                            add(ops[1].clone());
                        }
                        if fixed(&ops[1]) {
                            add(ops[0].clone());
                        }
                    }
                });
                cols.iter().map(|i| format!("v{i}")).collect()
            };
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
                    .collect::<Vec<_>>()
                    .join(", ");
                yield format!("CREATE INDEX ON {policy_leaf} ({index_columns})");
            }
            if bound_columns.len() > 1 {
                let statistics_columns = bound_columns.join(", ");
                yield format!("CREATE STATISTICS ON {statistics_columns} FROM {policy_leaf}");
            }
            // Indexes inherited from casbin.role_closure lead with its constant model/gtype columns.
            for (gtype, _) in self.role_types() {
                let closure_leaf = self.closure_leaf_name(&gtype);
                yield format!("CREATE INDEX ON {closure_leaf} (member, dom, role)");
                yield format!("CREATE INDEX ON {closure_leaf} (role, dom, member)");
                yield format!("CREATE STATISTICS ON dom, member, role FROM {closure_leaf}");
            }
        }
    }

    /// Statements that recompute the closure of role definition `gtype` up to the hierarchy limit.
    /// With a wildcard domain W, a path may mix W-links with links of one concrete domain.
    pub fn closure_rebuild_sql_iter(&self, gtype: &str) -> impl Iterator<Item = String> {
        gen move {
            let closure_leaf = self.closure_leaf_name(gtype);
            let role_leaf = self.rule_leaf_name(gtype);
            let model = self.name.quoted();
            let quoted_gtype = gtype.quoted();
            let max_depth = self.max_hierarchy_level;
            let dom = if self.role(gtype).is_some_and(RoleDefinition::has_domain) {
                "v2"
            } else {
                "''"
            };
            let (link_matches, next_dom) = match self.wildcard(gtype) {
                Some(wildcard) => {
                    let wildcard = wildcard.quoted();
                    (
                        format!(
                            "(links.dom = paths.dom OR links.dom = {wildcard} OR paths.dom = {wildcard})"
                        ),
                        format!("CASE WHEN paths.dom = {wildcard} THEN links.dom ELSE paths.dom END"),
                    )
                }
                None => ("links.dom = paths.dom".to_owned(), "paths.dom".to_owned()),
            };
            yield format!("DELETE FROM {closure_leaf}");
            yield format!(
                "INSERT INTO {closure_leaf} (model, gtype, dom, member, role, depth)
                WITH RECURSIVE links AS (
                    SELECT DISTINCT v0 AS member, v1 AS role, {dom} AS dom
                    FROM {role_leaf}
                    WHERE v0 <> v1
                ), paths(member, role, dom, depth) AS (
                    SELECT member, role, dom, 1 FROM links
                    UNION
                    SELECT paths.member, links.role, {next_dom}, paths.depth + 1
                    FROM paths JOIN links ON links.member = paths.role AND {link_matches}
                    WHERE paths.depth < {max_depth}
                )
                SELECT {model}, {quoted_gtype}, dom, member, role, min(depth)
                FROM paths
                WHERE member <> role
                GROUP BY dom, member, role"
            );
        }
    }

    /// Statements that recompute casbin.subject_level the way casbin-go orders subjects: BFS levels
    /// from the roots of g per literal domain; with several paths the deepest wins; members never
    /// reached from a root (cycles) get level 1.
    pub fn subject_levels_sql_iter(&self) -> impl Iterator<Item = String> {
        gen move {
            let model = self.name.quoted();
            let role_leaf = self.rule_leaf_name("g");
            let dom = if self.role("g").is_some_and(RoleDefinition::has_domain) {
                "v2"
            } else {
                "''"
            };
            yield format!("DELETE FROM casbin.subject_level WHERE model = {model}");
            yield format!(
                "INSERT INTO casbin.subject_level (model, dom, name, level)
                WITH RECURSIVE links AS (
                    SELECT DISTINCT v0 AS child, v1 AS parent, {dom} AS dom
                    FROM {role_leaf}
                ), nodes AS (
                    SELECT dom, child AS name FROM links
                    UNION
                    SELECT dom, parent FROM links
                ), walk(dom, name, level) AS (
                    SELECT nodes.dom, nodes.name, 0
                    FROM nodes
                    WHERE NOT EXISTS (
                        SELECT 1 FROM links WHERE links.dom = nodes.dom AND links.child = nodes.name
                    )
                    UNION
                    SELECT walk.dom, links.child, walk.level + 1
                    FROM walk JOIN links ON links.dom = walk.dom AND links.parent = walk.name
                    WHERE walk.level < 64
                )
                SELECT {model}, nodes.dom, nodes.name, coalesce(
                    (SELECT max(walk.level) FROM walk WHERE walk.dom = nodes.dom AND walk.name = nodes.name),
                    1
                )
                FROM nodes"
            );
        }
    }

    /// Drops a model's partitions and subject levels. Takes only the name: a model compiled by an
    /// older pg_casbin cannot be loaded, yet must stay droppable.
    pub fn drop_sql_iter(name: &str) -> impl Iterator<Item = String> {
        gen move {
            let model = name.quoted();
            yield format!("DELETE FROM casbin.subject_level WHERE model = {model}");
            yield format!("DROP TABLE IF EXISTS casbin.rule_{name}");
            yield format!("DROP TABLE IF EXISTS casbin.role_closure_{name}");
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
