//! Materialized paths of trees hinted `deep`: each node's row in
//! `pgcasbin._role_path_<model>__<gtype>` holds the node and its roles up to the root, nearest
//! first, in place of a closure row per role. Moving a node rewrites one row per node below it,
//! not one per node and role. Paths stop after `max_hierarchy_level` links. With `leafy`, only roles
//! have rows; their members reach them through their own links.
//!
//! A row is per node and domain. Values of reflexive columns (see `Model::reflexive_columns`) have
//! a row of their own in domain '', whose path is the value alone, unless the value is a node of
//! domain '' already.

use super::{Changes, ClosureRows, IvmStmt};
use crate::Error;
use crate::model::{Key, Model};
use itertools::Itertools;
use pgrx::spi::SpiClient;

impl Model {
    /// `pgcasbin._role_path_{name}__{gtype}`, the paths of tree `gtype`.
    pub fn path_table(&self, gtype: Key<'g'>) -> super::DerivedTable<'_> {
        super::DerivedTable::Path(self, gtype)
    }

    /// Creates the path table of tree `gtype`. A path holding its node twice is a cycle.
    pub(super) fn create_path_table_stmt(&self, gtype: Key<'g'>) -> impl std::fmt::Display + '_ {
        let (dom_def, key) = if self.has_domain(gtype) {
            ("dom text NOT NULL,", "member, dom")
        } else {
            ("", "member")
        };
        std::fmt::from_fn(move |f| {
            write!(
                f,
                "CREATE TABLE {table} (
                    member text NOT NULL,
                    {dom_def}
                    path text[] NOT NULL,
                    CONSTRAINT acyclic CHECK (NOT member = ANY (path[2:])),
                    PRIMARY KEY ({key})
                )",
                table = self.path_table(gtype)
            )
        })
    }

    /// Updates the paths of tree `gtype` after a statement changed links (`new_rows` those it
    /// added): the changed nodes and those below them are walked top-down from their roles' paths.
    /// A link closing a cycle gives its member a path holding it twice, which the table rejects.
    fn path_update_stmt(
        &self,
        gtype: Key<'g'>,
        transition_tables: &[&str],
        new_rows: Option<&str>,
    ) -> String {
        let table = self.path_table(gtype);
        let links = self.rule_table(gtype);
        let link_dom = self.dom_column(gtype, "l");
        let path_dom = self.dom_column(gtype, "p");
        let row_dom = self.dom_column(gtype, "r");
        let new_dom = self.dom_column(gtype, "t");
        let length = self.max_hierarchy_level + 1;
        let affected = self.path_affected_ctes(gtype, transition_tables);
        let in_affected = "IN (SELECT member, dom FROM affected)";
        let (columns, values) = self.path_row(gtype, "member", "dom", "path");
        let held = |v: &str| self.reflexive_held(gtype, v);
        let (cycles, cycle_rows) = new_rows.map_or_default(|new_rows| {
            (
                format!(
                    ", up(member, dom, node, seen) AS (
                    SELECT t.member, {new_dom}, t.role, ARRAY[t.member] FROM {new_rows} t
                    UNION ALL
                    SELECT up.member, up.dom, l.role, up.seen || up.node FROM up, LATERAL (
                        SELECT l.role FROM {links} l
                        WHERE l.member = up.node AND {link_dom} = up.dom AND l.member <> l.role OFFSET 0
                    ) l
                    WHERE up.node <> up.member AND NOT up.node = ANY (up.seen)
                )"
                ),
                "UNION ALL
                SELECT DISTINCT member, dom, ARRAY[member, member] FROM up WHERE node = member",
            )
            });
        // `held` stays in the filters, whose few rows probe it per row instead of hashing the rules.
        format!(
            "WITH RECURSIVE {affected}{cycles}, affected_state(member, dom, has_path) AS MATERIALIZED (
                SELECT a.member, a.dom, {has_a_path} FROM affected a
            ), walk(member, dom, path) AS (
                SELECT a.member, a.dom, (a.member || coalesce(parent.path, '{{}}'::text[]))[1:{length}]
                FROM affected_state a
                LEFT JOIN LATERAL (
                    SELECT l.role, p.path FROM {links} l
                    LEFT JOIN {table} p ON p.member = l.role AND {path_dom} = {link_dom}
                    WHERE l.member = a.member AND {link_dom} = a.dom AND l.member <> l.role
                    LIMIT 1
                ) parent ON true
                WHERE a.has_path AND (parent.role IS NULL OR ((parent.role, a.dom) {in_affected}) IS NOT TRUE)
                UNION ALL
                SELECT c.member, w.dom, (c.member || w.path)[1:{length}]
                FROM walk w, LATERAL (
                    SELECT l.member FROM {links} l
                    WHERE l.role = w.member AND {link_dom} = w.dom AND l.member <> l.role OFFSET 0
                ) c
                WHERE ((c.member, w.dom) {in_affected}) IS TRUE AND {has_c_path}
                AND NOT w.member = ANY (w.path[2:])
            ), fresh(member, dom, path) AS (
                SELECT member, dom, path FROM walk
                UNION ALL
                SELECT a.member, a.dom, ARRAY[a.member] FROM affected_state a
                WHERE a.dom = '' AND NOT a.has_path AND {held_a}
                {cycle_rows}
            ), gone AS (
                DELETE FROM {table} r USING affected_state a
                WHERE r.member = a.member AND {row_dom} = a.dom AND NOT a.has_path AND NOT (a.dom = '' AND {held_a})
            )
            INSERT INTO {table} AS r ({columns})
            SELECT {values} FROM fresh
            ON CONFLICT ({key}) DO UPDATE SET path = EXCLUDED.path WHERE r.path <> EXCLUDED.path",
            has_a_path = self.has_path(gtype, "a.member", "a.dom"),
            has_c_path = self.has_path(gtype, "c.member", "w.dom"),
            held_a = held("a.member"),
            key = self.path_key(gtype)
        )
    }

    /// Adds the rows of the values `values_query` selects, in domain '', unless they have one;
    /// existing ones are locked against a concurrent delete, in value order, as the delete locks
    /// them (see `Model::closure_reflexive_insert_stmt`).
    pub(super) fn path_reflexive_insert_stmt(&self, gtype: Key<'g'>, values_query: &str) -> String {
        let (columns, values) = self.path_row(gtype, "v", "''", "ARRAY[v]");
        format!(
            "INSERT INTO {table} AS r ({columns})
            SELECT DISTINCT {values} FROM ({values_query}) reflexive(v) ORDER BY 1
            ON CONFLICT ({key}) DO UPDATE SET path = r.path WHERE false",
            table = self.path_table(gtype),
            key = self.path_key(gtype)
        )
    }

    /// Statements that lock and then drop the rows in domain '' of the values `values_query`
    /// selects that no rule holds in a reflexive column any more and that are no nodes there (see
    /// `Model::closure_reflexive_delete_stmts`).
    pub(super) fn path_reflexive_delete_stmts(
        &self,
        gtype: Key<'g'>,
        values_query: &str,
    ) -> [String; 2] {
        let table = self.path_table(gtype);
        let rows_where_clause = format!(
            "{dom} = '' AND r.member <> '' AND r.member IN ({values_query})",
            dom = self.dom_column(gtype, "r")
        );
        [
            format!(
                "SELECT 1 FROM {table} r WHERE {rows_where_clause} ORDER BY r.member FOR UPDATE"
            ),
            format!(
                "DELETE FROM {table} r WHERE {rows_where_clause} AND NOT {held} AND NOT {has_path}",
                held = self.reflexive_held(gtype, "r.member"),
                has_path = self.has_path(gtype, "r.member", "''")
            ),
        ]
    }

    /// Statements that recompute every path of tree `gtype`, from its roots down, and the rows of
    /// the values of its reflexive columns.
    pub(super) fn path_rebuild_stmt_iter(&self, gtype: Key<'g'>) -> impl Iterator<Item = String> {
        let table = self.path_table(gtype);
        let links = self.rule_table(gtype);
        let link_dom = self.dom_column(gtype, "l");
        let root_dom = self.dom_column(gtype, "p");
        let (columns, values) = self.path_row(gtype, "member", "dom", "path");
        [
            format!("DELETE FROM {table}"),
            format!(
                "INSERT INTO {table} ({columns})
                WITH RECURSIVE walk(member, dom, path) AS (
                    SELECT n.member, n.dom, ARRAY[n.member]
                    FROM (
                        SELECT DISTINCT l.role AS member, {link_dom} AS dom FROM {links} l WHERE l.member <> l.role
                    ) n
                    WHERE NOT EXISTS (
                        SELECT 1 FROM {links} p WHERE p.member = n.member AND {root_dom} = n.dom AND p.member <> p.role
                    )
                    UNION ALL
                    SELECT c.member, w.dom, (c.member || w.path)[1:{length}]
                    FROM walk w, LATERAL (
                        SELECT l.member FROM {links} l
                        WHERE l.role = w.member AND {link_dom} = w.dom AND l.member <> l.role OFFSET 0
                    ) c
                    WHERE {has_path} AND NOT w.member = ANY (w.path[2:])
                )
                SELECT {values} FROM walk",
                length = self.max_hierarchy_level + 1,
                has_path = self.has_path(gtype, "c.member", "w.dom")
            ),
        ]
        .into_iter()
        .chain(
            self.reflexive_values_query(gtype)
                .map(|values_query| self.path_reflexive_insert_stmt(gtype, &values_query)),
        )
    }

    /// The column list of a path row and its values, `member` and `path` as given, with `dom` if
    /// the tree has a domain.
    fn path_row(
        &self,
        gtype: Key<'g'>,
        member: &str,
        dom: &str,
        path: &str,
    ) -> (&'static str, String) {
        if self.has_domain(gtype) {
            ("member, dom, path", format!("{member}, {dom}, {path}"))
        } else {
            ("member, path", format!("{member}, {path}"))
        }
    }

    /// The key of a path row, for ON CONFLICT.
    fn path_key(&self, gtype: Key<'g'>) -> &'static str {
        if self.has_domain(gtype) {
            "member, dom"
        } else {
            "member"
        }
    }

    /// Whether node `member` has a path in domain `dom` of tree `gtype`: if it is in a link there,
    /// or with leafy, the role of one.
    /// Scalar subqueries rather than EXISTS, which the planner may hash over every link when it
    /// expects many nodes.
    fn has_path(&self, gtype: Key<'g'>, member: &str, dom: &str) -> String {
        let links = self.rule_table(gtype);
        let link_dom = self.dom_column(gtype, "x");
        let as_role = format!(
            "(SELECT true FROM {links} x WHERE x.role = {member} AND {link_dom} = {dom} AND x.member <> x.role LIMIT 1) IS NOT NULL"
        );
        if self.is_leafy(gtype) {
            as_role
        } else {
            format!(
                "({as_role} OR (SELECT true FROM {links} x WHERE x.member = {member} AND {link_dom} = {dom} AND x.member <> x.role LIMIT 1) IS NOT NULL)"
            )
        }
    }

    /// Whether value `v` keeps a row in domain '': '' itself, or held by a rule in a reflexive
    /// column.
    fn reflexive_held(&self, gtype: Key<'g'>, v: &str) -> String {
        let columns = self.reflexive_columns(gtype);
        if columns.is_empty() {
            return "false".to_owned();
        }
        let held = columns
            .iter()
            .map(|&(p, j)| {
                format!(
                    "EXISTS (SELECT 1 FROM {rule_table} p WHERE p.{column} = {v})",
                    rule_table = self.rule_table(p),
                    column = self.field_columns(p)[j]
                )
            })
            .join(" OR ");
        format!("({v} = '' OR {held})")
    }

    /// The `changed_links`, `changed` and `affected` CTEs of a path update, the latter two as
    /// (member, dom): the members of the links a statement changed, their roles that get their
    /// first row or lose their last one, and the nodes below them, whose paths hold them.
    pub(super) fn path_affected_ctes(&self, gtype: Key<'g'>, transition_tables: &[&str]) -> String {
        let table = self.path_table(gtype);
        let path_dom = self.dom_column(gtype, "p");
        // The links below a node find the nodes below it by role, with leafy those that have a
        // path, the roles. Not the paths holding it: the planner scans them, as it cannot tell a
        // node is in few.
        let links = self.rule_table(gtype);
        let child_dom = self.dom_column(gtype, "l");
        let roles_only = if self.is_leafy(gtype) {
            format!(
                " WHERE {has_path}",
                has_path = self.has_path(gtype, "l.member", "below.dom")
            )
        } else {
            String::new()
        };
        let below = format!(
            "SELECT l.member, below.dom FROM below, LATERAL (
                SELECT l.member FROM {links} l
                WHERE l.role = below.member AND {child_dom} = below.dom AND l.member <> l.role OFFSET 0
            ) l{roles_only}"
        );
        // A role's own path stays unless it gets its first row or loses its last one.
        // `affected` is distinct over the recursive `below`, whose size the planner cannot tell:
        // estimated as few groups, it is hashed where checks look nodes up in it.
        format!(
            "{changed_links}, changed(member, dom) AS (
                SELECT t.member, t.dom FROM changed_links t
                UNION
                SELECT t.role, t.dom FROM changed_links t
                WHERE NOT EXISTS (SELECT 1 FROM {table} p WHERE p.member = t.role AND {path_dom} = t.dom)
                OR NOT {role_has_path}
            ), below(member, dom) AS (
                SELECT member, dom FROM changed
                UNION
                {below}
            ), affected(member, dom) AS MATERIALIZED (
                SELECT DISTINCT member, dom FROM below
            )",
            changed_links = self.changed_links_cte(gtype, transition_tables),
            role_has_path = self.has_path(gtype, "t.role", "t.dom")
        )
    }

    /// Whether member $1 reaches role $2 through tree `gtype` in domain $3 or $4, by at least one
    /// link: in its own path, or with leafy, through its link to a role, in that role's path.
    pub(super) fn path_has_link_query(&self, gtype: Key<'g'>) -> String {
        let table = self.path_table(gtype);
        let path_dom = self.dom_column(gtype, "p");
        let own = format!(
            "EXISTS (SELECT 1 FROM {table} p WHERE p.member = $1 AND p.path[2:] @> ARRAY[$2] AND {path_dom} IN ($3, $4))"
        );
        if !self.is_leafy(gtype) {
            return format!("SELECT {own}");
        }
        let links = self.rule_table(gtype);
        let link_dom = self.dom_column(gtype, "l");
        format!(
            "SELECT {own} OR EXISTS (
                SELECT 1 FROM {links} l, {table} p
                WHERE l.member = $1 AND l.member <> l.role AND {link_dom} IN ($3, $4)
                AND p.member = l.role AND {path_dom} = {link_dom}
                AND p.path[1:{max}] @> ARRAY[$2]
            )",
            max = self.max_hierarchy_level
        )
    }

    /// `closure_rows` of deep tree `gtype`, from the paths `alias`: a role of a member is in its
    /// path, or with leafy, in the path of an anchor `{alias}_a` of it, within the hierarchy limit.
    /// A value is its own role in every domain, as the closure's depth-0 rows.
    pub(super) fn path_rows(
        &self,
        gtype: Key<'g'>,
        alias: &str,
        member: Option<&str>,
        role: Option<&str>,
        dom: Option<&str>,
    ) -> ClosureRows {
        let paths = self.path_table(gtype);
        let leafy = self.is_leafy(gtype);
        let anchor = format!("{alias}_a");
        let holder = if leafy { anchor.as_str() } else { alias };
        let max = self.max_hierarchy_level;
        let conditions = [
            leafy.then(|| format!("{alias}.member = {anchor}.anchor")),
            member.map(|member| format!("{holder}.member = {member}")),
            role.map(|role| format!("{alias}.path @> array[{role}]")),
            role.filter(|_| leafy).map(|role| {
                format!(
                    "({anchor}.member = {anchor}.anchor or array_position({alias}.path, {role}) <= {max})"
                )
            }),
            dom.filter(|_| leafy)
                .map(|dom| format!("({anchor}.member = {anchor}.anchor or {anchor}.dom = {dom})")),
            dom.map(|dom| match role {
                Some(role) => format!("({alias}.dom in ({dom}, '') or {alias}.member = {role})"),
                None => format!("{alias}.dom in ({dom}, '')"),
            }),
        ]
        .into_iter()
        .flatten()
        .collect_vec();
        let path = if leafy {
            format!(
                "case when {anchor}.member = {anchor}.anchor then {alias}.path else {alias}.path[1:{max}] end"
            )
        } else {
            format!("{alias}.path")
        };
        ClosureRows {
            from_clause: if leafy {
                format!(
                    "{anchors} {anchor}, {paths} {alias}",
                    anchors = self.anchor_subquery(gtype)
                )
            } else {
                format!("{paths} {alias}")
            },
            where_clause: if conditions.is_empty() {
                "true".to_owned()
            } else {
                format!("({conditions})", conditions = conditions.join(" and "))
            },
            member: if leafy {
                format!("{anchor}.member")
            } else {
                format!("{alias}.member")
            },
            role: format!("unnest({path})"),
        }
    }
}

/// Updates the paths of deep tree `gtype` for the links a statement changed.
pub(super) fn update(
    client: &mut SpiClient,
    model: &Model,
    gtype: Key<'g'>,
    changes: Changes,
) -> Result<(), Error> {
    let tables = changes.tables;
    model.run_ivm_stmt(client, IvmStmt::Update, gtype, tables, || {
        model.path_update_stmt(gtype, tables, changes.new_rows)
    })
}
