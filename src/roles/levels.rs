//! Subject levels (`pgcasbin._subject_level_<model>`) of subjectPriority models, recomputed from
//! role definition g whenever it changes.

use crate::EXTSCHEMA;
use crate::model::{Key, Model, RoleDefinition};

impl Model {
    /// `pgcasbin._subject_level_{name}`, the level of each subject of role definition g.
    #[inline]
    pub fn subject_level_table(&self) -> String {
        format!("{EXTSCHEMA}._subject_level_{}", self.name)
    }

    /// Creates the subject level table.
    pub fn create_subject_level_table_stmt(&self) -> String {
        let has_domain = self
            .role(Key::default())
            .is_some_and(RoleDefinition::has_domain);
        let (dom_def, level_key) = if has_domain {
            ("dom text NOT NULL,", "dom, name")
        } else {
            ("", "name")
        };
        format!(
            "CREATE TABLE {subject_levels} (
                {dom_def}
                name text NOT NULL,
                level int NOT NULL,
                PRIMARY KEY ({level_key})
            )",
            subject_levels = self.subject_level_table()
        )
    }

    /// Statements that recompute the subject levels the way casbin-go orders subjects: BFS levels
    /// from the roots of g per literal domain; with several paths the deepest wins; members never
    /// reached from a root (cycles) get level 1.
    pub fn subject_levels_stmt_iter(&self) -> impl Iterator<Item = String> {
        gen move {
            let subject_levels = self.subject_level_table();
            let role_table = self.rule_table(Key::<'g'>::default());
            let link_dom = self.dom_column(Key::default(), "l");
            let (insert_columns, dom_value) = if self
                .role(Key::default())
                .is_some_and(RoleDefinition::has_domain)
            {
                ("dom, name, level", "nodes.dom, ")
            } else {
                ("name, level", "")
            };
            yield format!("DELETE FROM {subject_levels}");
            yield format!(
                "INSERT INTO {subject_levels} ({insert_columns})
                WITH RECURSIVE links AS (
                    SELECT DISTINCT l.member AS child, l.role AS parent, {link_dom} AS dom
                    FROM {role_table} l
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
                SELECT {dom_value}nodes.name, coalesce(levels.level, 1)
                FROM nodes LEFT JOIN (
                    SELECT dom, name, max(level) AS level FROM walk GROUP BY dom, name
                ) levels USING (dom, name)"
            );
        }
    }
}
