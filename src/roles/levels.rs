//! Subject levels (`pgcasbin._subject_level_<model>`) of subjectPriority models, recomputed from
//! role definition g whenever it changes.

use super::DerivedTable;
use crate::EXTSCHEMA;
use crate::model::{Key, Model};

/// Levels the BFS stops at, which ends it on cycles.
const MAX_LEVEL_DEPTH: i32 = 64;

impl Model {
    /// `pgcasbin._subject_level_{name}`, the level of each subject of role definition g.
    #[inline]
    pub fn subject_level_table(&self) -> String {
        format!(
            "{EXTSCHEMA}.{prefix}_{name}",
            prefix = DerivedTable::SubjectLevel.prefix(),
            name = self.name
        )
    }

    /// Creates the subject level table.
    pub fn create_subject_level_table_stmt(&self) -> String {
        let has_domain = self.has_domain(Key::default());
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

    /// Recomputes the subject levels the way casbin-go orders subjects: BFS levels from the roots
    /// of g per literal domain; with several paths the deepest wins; members never reached from a
    /// root (cycles) get level 1. Only rows whose level changed are written.
    pub fn subject_levels_stmt(&self) -> String {
        let subject_levels = self.subject_level_table();
        let role_table = self.rule_table(Key::<'g'>::default());
        let link_dom = self.dom_column(Key::default(), "l");
        let level_dom = self.dom_column(Key::default(), "s");
        let (insert_columns, level_key) = if self.has_domain(Key::default()) {
            ("dom, name, level", "dom, name")
        } else {
            ("name, level", "name")
        };
        // `gone` deletes and the INSERT upserts disjoint rows.
        format!(
            "WITH RECURSIVE links AS (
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
                WHERE walk.level < {MAX_LEVEL_DEPTH}
            ), fresh AS (
                SELECT nodes.dom, nodes.name, coalesce(levels.level, 1) AS level
                FROM nodes LEFT JOIN (
                    SELECT dom, name, max(level) AS level FROM walk GROUP BY dom, name
                ) levels USING (dom, name)
            ), gone AS (
                DELETE FROM {subject_levels} s
                WHERE NOT EXISTS (SELECT 1 FROM fresh f WHERE f.dom = {level_dom} AND f.name = s.name)
            )
            INSERT INTO {subject_levels} AS s ({insert_columns})
            SELECT {insert_columns} FROM fresh
            ON CONFLICT ({level_key}) DO UPDATE SET level = EXCLUDED.level
            WHERE s.level <> EXCLUDED.level"
        )
    }
}
