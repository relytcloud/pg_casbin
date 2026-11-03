//! SQL for a model's objects: table names, the statements that create and drop its rule and
//! closure partitions (with indexes, statistics and change triggers), and keep its role closure
//! and subject levels current.

use crate::EXTSCHEMA;
use crate::matcher::{self, Operand, equality};
use crate::model::{Model, RULE_COLUMNS, RoleDefinition};
use crate::pg::Quote;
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
    fn closure_table_name(&self) -> String {
        format!("{EXTSCHEMA}.role_closure_{}", self.name)
    }

    /// `pgcasbin.role_closure_{name}__{gtype}`, the closure of one role definition.
    #[inline]
    pub fn closure_leaf_name(&self, gtype: &str) -> String {
        format!("{EXTSCHEMA}.role_closure_{}__{gtype}", self.name)
    }

    /// Creates the model's partitions and change triggers.
    pub fn create_sql_iter(&self) -> impl Iterator<Item = String> {
        gen move {
            let rule_table = self.rule_table_name();
            let closure_table = self.closure_table_name();
            let model = self.name.quoted();
            yield format!(
                "CREATE TABLE {rule_table}
                PARTITION OF {EXTSCHEMA}.rule FOR VALUES IN ({model})
                PARTITION BY LIST (ptype)"
            );
            yield format!("ALTER TABLE {rule_table} ALTER COLUMN model SET DEFAULT {model}");
            yield format!(
                "CREATE TABLE {closure_table}
                PARTITION OF {EXTSCHEMA}.role_closure FOR VALUES IN ({model})
                PARTITION BY LIST (gtype)"
            );
            for ptype in self.ptypes() {
                let rule_leaf = self.rule_leaf_name(&ptype);
                // Fields the rule type does not define stay '', as Casbin's adapters store them.
                let arity = self.arity(&ptype).expect("listed rule type");
                let unused_fields = if arity < RULE_COLUMNS {
                    let empty = (arity..RULE_COLUMNS)
                        .map(|i| format!("v{i} = ''"))
                        .collect::<Vec<_>>();
                    format!(
                        "(CONSTRAINT unused_fields_empty CHECK ({}))",
                        empty.join(" AND ")
                    )
                } else {
                    String::new()
                };
                let ptype = ptype.quoted();
                yield format!(
                    "CREATE TABLE {rule_leaf}
                    PARTITION OF {rule_table} {unused_fields} FOR VALUES IN ({ptype})"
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
                        FOR EACH STATEMENT EXECUTE FUNCTION {EXTSCHEMA}.rule_changed({model})"
                    );
                }
            }
        }
    }

    /// Creates optional indexes and extended statistics that make enforcement fast.
    pub fn create_index_sql_iter(&self) -> impl Iterator<Item = String> {
        gen move {
            let policy_leaf = self.rule_leaf_name("p");
            // Rule columns compared with request fields: by `==`, as `p.x == r.x || p.x == "*"`, or as
            // the rule side of a role call whose other side is a request field or literal.
            let bound_columns: Vec<String> = {
                let root = matcher::parse(&self.matcher).expect("compiled matcher parses");
                let mut cols: Vec<usize> = vec![];
                let mut add = |o: Option<Operand>| {
                    if let Some(Operand::P(i)) = o
                        && !cols.contains(&i)
                    {
                        cols.push(i);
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
                    if let Expr::Or(xs, _) = e
                        && let Some((col, values)) = self.any_of(xs)
                        && values.iter().any(|v| matches!(v, Operand::R(_)))
                    {
                        add(Some(col));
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
            // Indexes inherited from pgcasbin.role_closure lead with its constant model/gtype columns.
            for (gtype, _) in self.role_types() {
                let closure_leaf = self.closure_leaf_name(&gtype);
                yield format!("CREATE INDEX ON {closure_leaf} (member, dom, role)");
                yield format!("CREATE INDEX ON {closure_leaf} (role, dom, member)");
                yield format!("CREATE STATISTICS ON dom, member, role FROM {closure_leaf}");
            }
        }
    }

    /// A query listing the statements that drop the indexes and extended statistics
    /// `create_index_sql_iter` made on the model's partitions; those inherited from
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

    /// Statements that recompute the whole closure of role definition `gtype`.
    pub fn closure_rebuild_sql_iter(&self, gtype: &str) -> impl Iterator<Item = String> {
        gen move {
            let closure_leaf = self.closure_leaf_name(gtype);
            let model = self.name.quoted();
            let quoted_gtype = gtype.quoted();
            let paths = self.closure_paths_sql(gtype, None);
            yield format!("DELETE FROM {closure_leaf}");
            yield format!(
                "INSERT INTO {closure_leaf} (model, gtype, dom, member, role, depth)
                WITH RECURSIVE {paths}
                SELECT {model}, {quoted_gtype}, dom, member, role, min(depth)
                FROM paths
                WHERE member <> role
                GROUP BY dom, member, role"
            );
        }
    }

    /// Updates the closure of role definition `gtype` after a statement changed its links, given
    /// the statement's transition tables. Only the rows of the changed links' members, and of every
    /// member that reaches one of them, can change. Their paths are walked along their own links
    /// until they leave that set, and continue with the unchanged closure rows of the member they
    /// leave it at, so the cost follows the rows recomputed, not the size of the model.
    pub fn closure_update_sql(&self, gtype: &str, transition_tables: &[&str]) -> String {
        let closure_leaf = self.closure_leaf_name(gtype);
        let model = self.name.quoted();
        let quoted_gtype = gtype.quoted();
        let max_depth = self.max_hierarchy_level;
        let changed = transition_tables
            .iter()
            .map(|table| {
                format!("SELECT v0 FROM {table} WHERE model = {model} AND ptype = {quoted_gtype}")
            })
            .collect::<Vec<_>>()
            .join(" UNION ");
        let paths = self.closure_paths_sql(gtype, Some("SELECT member FROM affected"));
        let (closure_matches, closure_dom) = self.path_step_sql(gtype, "c.dom");
        // `stale` deletes and the INSERT upserts disjoint rows, so their order does not matter.
        format!(
            "WITH RECURSIVE changed(member) AS (
                {changed}
            ), affected(member) AS (
                SELECT member FROM changed
                UNION
                SELECT c.member FROM changed, LATERAL (
                    SELECT member FROM {closure_leaf} c WHERE c.role = changed.member OFFSET 0
                ) c
            ), {paths}, fresh AS (
                SELECT dom, member, role, min(depth) AS depth
                FROM (
                    SELECT dom, member, role, depth FROM paths
                    UNION ALL
                    SELECT {closure_dom}, paths.member, c.role, paths.depth + c.depth
                    FROM paths, LATERAL (
                        SELECT role, dom, depth FROM {closure_leaf} c
                        WHERE c.member = paths.role OFFSET 0
                    ) c
                    WHERE paths.role NOT IN (SELECT member FROM affected)
                    AND {closure_matches} AND paths.depth + c.depth <= {max_depth}
                ) all_paths
                WHERE member <> role
                GROUP BY dom, member, role
            ), stale AS (
                DELETE FROM {closure_leaf} closure
                WHERE (closure.dom, closure.member, closure.role) IN (
                    SELECT c.dom, c.member, c.role FROM affected, LATERAL (
                        SELECT dom, member, role FROM {closure_leaf} c
                        WHERE c.member = affected.member OFFSET 0
                    ) c
                    WHERE (c.dom, c.member, c.role) NOT IN (SELECT dom, member, role FROM fresh)
                )
            )
            INSERT INTO {closure_leaf} AS closure (model, gtype, dom, member, role, depth)
            SELECT {model}, {quoted_gtype}, dom, member, role, depth FROM fresh
            ON CONFLICT (model, gtype, dom, member, role) DO UPDATE SET depth = EXCLUDED.depth
            WHERE closure.depth <> EXCLUDED.depth"
        )
    }

    /// Whether a path in domain `paths.dom` may continue with a step (a link or a closure row) in
    /// domain `step_dom`, and its domain after the step. With a wildcard domain W, a path may mix
    /// W-steps with steps of one concrete domain.
    fn path_step_sql(&self, gtype: &str, step_dom: &str) -> (String, String) {
        match self.wildcard(gtype) {
            Some(wildcard) => {
                let wildcard = wildcard.quoted();
                (
                    format!(
                        "({step_dom} = paths.dom OR {step_dom} = {wildcard} OR paths.dom = {wildcard})"
                    ),
                    format!("CASE WHEN paths.dom = {wildcard} THEN {step_dom} ELSE paths.dom END"),
                )
            }
            None => (format!("{step_dom} = paths.dom"), "paths.dom".to_owned()),
        }
    }

    /// The `paths` CTE of role definition `gtype`: paths along its links up to the hierarchy limit,
    /// from and through the members `members` selects (all without it). Links are looked up per
    /// member in LATERAL subqueries the planner cannot flatten, so a walk costs an index probe per
    /// path, also when statistics are stale, as on a model loaded in the same transaction.
    fn closure_paths_sql(&self, gtype: &str, members: Option<&str>) -> String {
        let role_leaf = self.rule_leaf_name(gtype);
        let max_depth = self.max_hierarchy_level;
        let dom = if self.role(gtype).is_some_and(RoleDefinition::has_domain) {
            "links.v2"
        } else {
            "''"
        };
        let (link_matches, next_dom) = self.path_step_sql(gtype, dom);
        let (model, quoted_gtype) = (self.name.quoted(), gtype.quoted());
        // The constant model and ptype let lookups by v0 use the inherited unique index.
        let links_of = |member: &str| {
            format!(
                "LATERAL (
                    SELECT v0, v1, v2 FROM {role_leaf} l
                    WHERE l.model = {model} AND l.ptype = {quoted_gtype} AND l.v0 = {member}
                    AND l.v0 <> l.v1 OFFSET 0
                ) links"
            )
        };
        let (start, through) = match members {
            Some(m) => (
                format!("({m}) start(member), {}", links_of("start.member")),
                // Not a top-level IN, which the planner would turn into a join on estimates
                // that are poor for transition tables; this stays a hashed subplan.
                format!("(paths.role IN ({m})) IS TRUE"),
            ),
            None => (
                format!(
                    "{role_leaf} links WHERE links.model = {model} AND links.ptype = {quoted_gtype} \
                     AND links.v0 <> links.v1"
                ),
                "TRUE".to_owned(),
            ),
        };
        let walk = links_of("paths.role");
        format!(
            "paths(member, role, dom, depth) AS (
                SELECT links.v0, links.v1, {dom}, 1 FROM {start}
                UNION
                SELECT paths.member, links.v1, {next_dom}, paths.depth + 1
                FROM paths, {walk}
                WHERE paths.depth < {max_depth} AND {through} AND {link_matches}
            )"
        )
    }

    /// Statements that recompute pgcasbin.subject_level the way casbin-go orders subjects: BFS levels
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
            yield format!("DELETE FROM {EXTSCHEMA}.subject_level WHERE model = {model}");
            yield format!(
                "INSERT INTO {EXTSCHEMA}.subject_level (model, dom, name, level)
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
            yield format!("DELETE FROM {EXTSCHEMA}.subject_level WHERE model = {model}");
            yield format!("DROP TABLE IF EXISTS {EXTSCHEMA}.rule_{name}");
            yield format!("DROP TABLE IF EXISTS {EXTSCHEMA}.role_closure_{name}");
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
