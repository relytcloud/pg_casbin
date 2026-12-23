//! Transitive closures (`pgcasbin._role_closure_<model>__<gtype>`): a row per member and each role
//! it reaches, with the number of links between them. With `leafy`, only roles have rows; their
//! members reach them through their anchors (see `Model::anchor_subquery`).

use super::{Changes, ClosureRows, DerivedTable, IvmStmt};
use crate::Error;
use crate::model::{Key, Model};
use crate::pg::Quote;
use itertools::Itertools;
use pgrx::spi::SpiClient;

/// What `update_tree_link_stmt` does with the closure rows a link makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum TreeLinkMode {
    Delete,
    Insert,
}

impl Model {
    /// `pgcasbin._role_closure_{name}__{gtype}`, the transitive closure of one role definition.
    pub fn closure_table(&self, gtype: Key<'g'>) -> DerivedTable<'_> {
        DerivedTable::Closure(self, gtype)
    }

    /// Creates the closure table of role definition `gtype`.
    pub(super) fn create_closure_table_stmt(&self, gtype: Key<'g'>) -> String {
        // Reflexive rows (depth 0) hold in every domain; they are stored in domain ''.
        format!(
            "CREATE TABLE {closure_table} (
                member text NOT NULL,
                role text NOT NULL,
                {dom_def}
                depth int NOT NULL CHECK (depth >= 0),
                {constraints}
                PRIMARY KEY ({closure_key})
            )",
            closure_table = self.closure_table(gtype),
            closure_key = self.closure_key_columns(gtype),
            dom_def = if self.has_domain(gtype) {
                "dom text NOT NULL,"
            } else {
                ""
            },
            constraints = self
                .closure_constraints(gtype)
                .iter()
                .map(|(name, definition)| format!("CONSTRAINT {name} {definition},"))
                .join(" ")
        )
    }

    /// The table constraints of the closure of role definition `gtype`, by name: in a tree no
    /// member reaches itself through a link.
    pub(crate) fn closure_constraints(&self, gtype: Key<'g'>) -> Vec<(String, String)> {
        self.is_tree(gtype)
            .then(|| {
                (
                    "acyclic".to_owned(),
                    "CHECK (member <> role OR depth = 0)".to_owned(),
                )
            })
            .into_iter()
            .collect()
    }

    /// Adds reflexive closure rows (member = role, depth 0) of role definition `gtype` for the
    /// values `values_query` selects: joined by a check, they let a request field equal to a rule field
    /// match it. They hold in every domain, so they are stored in domain ''. Existing ones are
    /// locked against a concurrent delete (see `closure_reflexive_delete_stmts`); all in value
    /// order, as the delete locks them.
    pub(super) fn closure_reflexive_insert_stmt(
        &self,
        gtype: Key<'g'>,
        values_query: &str,
    ) -> String {
        let (insert_columns, insert_values) = self.closure_insert_row(gtype, "v, v, 0", "''");
        format!(
            "INSERT INTO {closure_table} ({insert_columns})
            SELECT DISTINCT {insert_values} FROM ({values_query}) reflexive(v) ORDER BY 1
            ON CONFLICT ({closure_key}) DO UPDATE SET depth = 0 WHERE false",
            closure_table = self.closure_table(gtype),
            closure_key = self.closure_key_columns(gtype)
        )
    }

    /// Statements that drop the reflexive rows of role definition `gtype` for the values
    /// `values_query` selects that no rule holds in a reflexive column any more: one
    /// locking the rows in value order, and one deleting them, which in READ COMMITTED sees the
    /// rules a concurrent insert committed while it waited for the lock. '' stays.
    pub(super) fn closure_reflexive_delete_stmts(
        &self,
        gtype: Key<'g'>,
        values_query: &str,
    ) -> [String; 2] {
        let closure_table = self.closure_table(gtype);
        let rows_where_clause = format!(
            "{closure_dom} = '' AND c.depth = 0 AND c.member <> '' AND c.member IN ({values_query})",
            closure_dom = self.dom_column(gtype, "c")
        );
        let roles_held = self.is_leafy(gtype).then(|| {
            format!(
                " AND NOT EXISTS (SELECT 1 FROM {links} l WHERE l.role = c.member)",
                links = self.rule_table(gtype)
            )
        });
        let held_where_clause = self
            .reflexive_columns(gtype)
            .iter()
            .map(|&(p, j)| {
                format!(
                    " AND NOT EXISTS (SELECT 1 FROM {rule_table} p WHERE p.{column} = c.member)",
                    rule_table = self.rule_table(p),
                    column = self.field_columns(p)[j]
                )
            })
            .chain(roles_held)
            .join("");
        [
            format!(
                "SELECT 1 FROM {closure_table} c WHERE {rows_where_clause} ORDER BY c.member FOR UPDATE"
            ),
            format!("DELETE FROM {closure_table} c WHERE {rows_where_clause}{held_where_clause}"),
        ]
    }

    /// Inserts the rows of the roles of `new_rows` of leafy `gtype` that have none, each just got
    /// its first member or is a root, and their depth-0 rows. A role reaches the roles it links
    /// to, and what those reach.
    fn new_role_rows_stmt(&self, gtype: Key<'g'>, new_rows: &str) -> String {
        let links = self.rule_table(gtype);
        let closure_table = self.closure_table(gtype);
        let (link_dom, closure_dom) = (self.dom_column(gtype, "l"), self.dom_column(gtype, "c"));
        let (step, dom) = match self.wildcard(gtype).map(Quote::quote_literal) {
            Some(wildcard) => (
                format!(
                    "({closure_dom} = {link_dom} OR {closure_dom} = {wildcard} OR {link_dom} = {wildcard})"
                ),
                format!("CASE WHEN {link_dom} = {wildcard} THEN {closure_dom} ELSE {link_dom} END"),
            ),
            None => (format!("{closure_dom} = {link_dom}"), link_dom.clone()),
        };
        let not_self = if self.is_tree(gtype) {
            ""
        } else {
            " WHERE member <> role"
        };
        let (insert_columns, insert_values) =
            self.closure_insert_row(gtype, "member, role, min(depth)", "dom");
        // The two inserts write disjoint rows, depth 0 and deeper ones, so their order does not
        // matter.
        format!(
            "WITH roles AS (
                SELECT DISTINCT t.role FROM {new_rows} t
                WHERE NOT EXISTS (SELECT 1 FROM {closure_table} c WHERE c.member = t.role AND c.depth > 0)
            ), role_rows AS (
                INSERT INTO {closure_table} ({insert_columns})
                SELECT {insert_values} FROM (
                    SELECT r.role AS member, l.role, {link_dom} AS dom, 1 AS depth
                    FROM roles r, {links} l WHERE l.member = r.role AND l.member <> l.role
                    UNION ALL
                    SELECT r.role, c.role, {dom}, 1 + c.depth
                    FROM roles r, {links} l, {closure_table} c
                    WHERE l.member = r.role AND l.member <> l.role AND c.member = l.role
                    AND c.depth > 0 AND {step} AND 1 + c.depth <= {max}
                ) derived{not_self}
                GROUP BY dom, member, role
                ON CONFLICT DO NOTHING
            )
            {reflexive_insert_stmt}",
            max = self.max_hierarchy_level,
            reflexive_insert_stmt = self
                .closure_reflexive_insert_stmt(gtype, &format!("SELECT t.role FROM {new_rows} t"))
        )
    }

    /// Deletes or inserts, by `mode`, the closure rows of tree `gtype` that the one link of `rows`
    /// makes: from its member and every member below it, to its role and every role above
    /// it. The closure rows read are those of other links, unchanged by the statement. A link
    /// closing a cycle makes a member its own role, which the closure's check rejects.
    fn update_tree_link_stmt(&self, gtype: Key<'g'>, rows: &str, mode: TreeLinkMode) -> String {
        let closure_table = self.closure_table(gtype);
        let (link_dom, closure_dom) = (self.dom_column(gtype, "t"), self.dom_column(gtype, "c"));
        // A leafy tree's closure holds rows of roles only: a member that is no role has none, and
        // the link's role, which may have just become one, reaches its roles through its own link.
        let (member_has_rows, role_rows) = if self.is_leafy(gtype) {
            let links = self.rule_table(gtype);
            let parent_dom = self.dom_column(gtype, "l");
            (
                format!(" WHERE EXISTS (SELECT 1 FROM {links} r WHERE r.role = t.member)"),
                format!(
                    "SELECT r.role, r.depth FROM {links} l, LATERAL (
                        SELECT l.role, 1
                        UNION ALL
                        SELECT c.role, 1 + c.depth FROM {closure_table} c
                        WHERE c.member = l.role AND {closure_dom} = {link_dom} AND c.depth > 0
                    ) r(role, depth)
                    WHERE l.member = t.role AND {parent_dom} = {link_dom} AND l.member <> l.role"
                ),
            )
        } else {
            (
                String::new(),
                format!(
                    "SELECT c.role, c.depth FROM {closure_table} c
                    WHERE c.member = t.role AND {closure_dom} = {link_dom} AND c.depth > 0"
                ),
            )
        };
        let pairs = format!(
            "{rows} t, LATERAL (
                SELECT t.member, 0{member_has_rows}
                UNION ALL
                SELECT c.member, c.depth FROM {closure_table} c
                WHERE c.role = t.member AND {closure_dom} = {link_dom} AND c.depth > 0
            ) below(member, depth), LATERAL (
                SELECT t.role, 0
                UNION ALL
                {role_rows}
            ) above(role, depth)"
        );
        match mode {
            TreeLinkMode::Insert => {
                let (insert_columns, insert_values) = self.closure_insert_row(
                    gtype,
                    "below.member, above.role, below.depth + 1 + above.depth",
                    &link_dom,
                );
                format!(
                    "INSERT INTO {closure_table} AS closure ({insert_columns})
                SELECT {insert_values} FROM {pairs}
                WHERE below.depth + 1 + above.depth <= {max_depth}
                ON CONFLICT ({closure_key}) DO UPDATE SET depth = EXCLUDED.depth
                WHERE closure.depth <> EXCLUDED.depth",
                    max_depth = self.max_hierarchy_level,
                    closure_key = self.closure_key_columns(gtype)
                )
            }
            TreeLinkMode::Delete => {
                format!(
                    "DELETE FROM {closure_table} c USING {pairs}
                WHERE c.member = below.member AND c.role = above.role
                AND {closure_dom} = {link_dom} AND c.depth > 0"
                )
            }
        }
    }

    /// Updates the closure of role definition `gtype` after a statement changed links of concrete
    /// domains: only the members reaching a changed one are walked, and their paths reuse the
    /// unchanged closure rows once they leave that set, so the cost follows the rows recomputed.
    /// `target` is the domain whose rows a path is for.
    fn closure_update_stmt(
        &self,
        gtype: Key<'g'>,
        transition_tables: &[&str],
        inserted_only: bool,
    ) -> String {
        let role_table = self.rule_table(gtype);
        let closure_table = self.closure_table(gtype);
        let closure_dom = self.dom_column(gtype, "c");
        let (insert_columns, insert_values) =
            self.closure_insert_row(gtype, "member, role, depth", "dom");
        let closure_key = self.closure_key_columns(gtype);
        let max_depth = self.max_hierarchy_level;
        let affected = self.affected_ctes(gtype, transition_tables);
        let wildcard = self.wildcard(gtype).map(Quote::quote_literal);
        // Domains a path for `target` may step through, and its domain after a step into `next`.
        let dom_filter = |target: &str| match &wildcard {
            Some(wildcard) => format!("IN ({target}, {wildcard})"),
            None => format!("= {target}"),
        };
        let next_dom = |path: &str, next: &str| match &wildcard {
            Some(wildcard) => format!("CASE WHEN {path} = {wildcard} THEN {next} ELSE {path} END"),
            None => path.to_owned(),
        };
        let link_dom = self.dom_column(gtype, "l");
        let links_of = |member: &str, target: &str| {
            format!(
                "LATERAL (
                    SELECT l.role, {link_dom} AS dom FROM {role_table} l
                    WHERE l.member = {member} AND l.member <> l.role AND {link_dom} {dom_filter} OFFSET 0
                ) links",
                dom_filter = dom_filter(target)
            )
        };
        let (start_links, walk_links) = (
            links_of("start.member", "start.dom"),
            links_of("paths.role", "paths.target"),
        );
        let (start_dom, walk_dom, jump_dom) = (
            next_dom("links.dom", "links.dom"),
            next_dom("paths.dom", "links.dom"),
            next_dom("paths.dom", "c.dom"),
        );
        let reused_dom_filter = dom_filter("paths.target");
        // Not top-level IN, which the planner would turn into joins on estimates that are poor for
        // transition tables; these stay hashed subplans.
        let in_affected = "((paths.role, paths.target) IN (SELECT member, dom FROM affected))";
        // A leafy definition's closure holds rows of roles only.
        let roles_only = if self.is_leafy(gtype) {
            format!(" WHERE EXISTS (SELECT 1 FROM {role_table} r WHERE r.role = start.member)")
        } else {
            String::new()
        };
        // A tree keeps a member reaching itself, which its closure's check rejects as a cycle.
        let not_self = if self.is_tree(gtype) {
            ""
        } else {
            " AND member <> role"
        };
        // `stale` deletes and the INSERT upserts disjoint rows, so their order does not matter. It
        // deletes the rows it found by ctid, which no join estimate can turn into a scan. Links
        // only added leave every path in place, so no row is stale.
        let stale = if inserted_only {
            String::new()
        } else {
            format!(
                ", stale AS (
                DELETE FROM {closure_table}
                WHERE ctid = ANY (ARRAY(
                    SELECT c.ctid FROM affected, LATERAL (
                        SELECT ctid, role FROM {closure_table} c
                        WHERE c.member = affected.member AND {closure_dom} = affected.dom AND c.depth > 0
                        OFFSET 0
                    ) c
                    WHERE (affected.dom, affected.member, c.role) NOT IN (SELECT dom, member, role FROM fresh)
                ))
            )"
            )
        };
        format!(
            "WITH RECURSIVE {affected}, paths(member, role, target, dom, depth) AS (
                SELECT start.member, links.role, start.dom, {start_dom}, 1
                FROM affected start, {start_links}{roles_only}
                UNION
                SELECT paths.member, links.role, paths.target, {walk_dom}, paths.depth + 1
                FROM paths, {walk_links}
                WHERE paths.depth < {max_depth} AND {in_affected} IS TRUE
            ), fresh AS (
                SELECT dom, member, role, min(depth) AS depth
                FROM (
                    SELECT target, dom, member, role, depth FROM paths
                    UNION ALL
                    SELECT paths.target, {jump_dom}, paths.member, c.role, paths.depth + c.depth
                    FROM paths, LATERAL (
                        SELECT c.role, {closure_dom} AS dom, c.depth FROM {closure_table} c
                        WHERE c.member = paths.role AND {closure_dom} {reused_dom_filter} OFFSET 0
                    ) c
                    WHERE {in_affected} IS NOT TRUE AND paths.depth + c.depth <= {max_depth}
                ) all_paths
                WHERE dom = target{not_self}
                GROUP BY dom, member, role
            ){stale}
            INSERT INTO {closure_table} AS closure ({insert_columns})
            SELECT {insert_values} FROM fresh
            ON CONFLICT ({closure_key}) DO UPDATE SET depth = EXCLUDED.depth
            WHERE closure.depth <> EXCLUDED.depth"
        )
    }

    /// Statements that recompute the whole closure of role definition `gtype`.
    pub(super) fn closure_rebuild_stmt_iter(
        &self,
        gtype: Key<'g'>,
    ) -> impl Iterator<Item = String> {
        gen move {
            let closure_table = self.closure_table(gtype);
            let paths = self.closure_paths_cte(gtype);
            let (insert_columns, insert_values) =
                self.closure_insert_row(gtype, "member, role, min(depth)", "dom");
            // A tree keeps a member reaching itself, which its closure's check rejects as a cycle.
            let not_self = if self.is_tree(gtype) {
                ""
            } else {
                "WHERE member <> role"
            };
            yield format!("DELETE FROM {closure_table}");
            yield format!(
                "INSERT INTO {closure_table} ({insert_columns})
                WITH RECURSIVE {paths}
                SELECT {insert_values}
                FROM paths
                {not_self}
                GROUP BY dom, member, role"
            );
            if let Some(values_query) = self.self_values_query(gtype) {
                yield self.closure_reflexive_insert_stmt(gtype, &values_query);
            }
        }
    }

    /// The key of role definition `gtype`'s closure table: `member, dom, role`, without dom if it
    /// has no domain.
    fn closure_key_columns(&self, gtype: Key<'g'>) -> &'static str {
        if self.has_domain(gtype) {
            "member, dom, role"
        } else {
            "member, role"
        }
    }

    /// The column list and the values of a row of role definition `gtype`'s closure: member, role
    /// and depth as `values` gives them, and the domain `dom` if the closure has one.
    fn closure_insert_row(
        &self,
        gtype: Key<'g'>,
        values: &str,
        dom: &str,
    ) -> (&'static str, String) {
        if self.has_domain(gtype) {
            ("member, role, depth, dom", format!("{values}, {dom}"))
        } else {
            ("member, role, depth", values.to_owned())
        }
    }

    /// The `changed_links`, `changed` and `affected` CTEs of a closure update, the latter two as
    /// (member, dom): the members of the links a statement changed in their links' domains (''
    /// without one), and in each domain those members with every member that reaches one of them
    /// there or through wildcard links.
    pub(super) fn affected_ctes(&self, gtype: Key<'g'>, transition_tables: &[&str]) -> String {
        let closure_table = self.closure_table(gtype);
        let reaching_dom_filter = match self.wildcard(gtype) {
            Some(wildcard) => format!(
                "IN (changed.dom, {wildcard})",
                wildcard = wildcard.quote_literal()
            ),
            None => "= changed.dom".to_owned(),
        };
        let closure_dom = self.dom_column(gtype, "c");
        format!(
            "{changed_links}, changed(member, dom) AS (
                SELECT DISTINCT member, dom FROM changed_links
            ), affected(member, dom) AS (
                SELECT member, dom FROM changed
                UNION
                SELECT c.member, changed.dom FROM changed, LATERAL (
                    SELECT member FROM {closure_table} c
                    WHERE c.role = changed.member AND {closure_dom} {reaching_dom_filter} OFFSET 0
                ) c
            )",
            changed_links = self.changed_links_cte(gtype, transition_tables)
        )
    }

    /// Whether a path in domain `paths.dom` may continue with a link in domain `step_dom`, and its
    /// domain after the step. With a wildcard domain W, a path may mix W-links with links of one
    /// concrete domain.
    fn path_step(&self, gtype: Key<'g'>, step_dom: &str) -> (String, String) {
        match self.wildcard(gtype) {
            Some(wildcard) => {
                let wildcard = wildcard.quote_literal();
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

    /// The `paths` CTE of role definition `gtype`: paths along all its links up to the hierarchy
    /// limit. Each step looks its links up per member in a LATERAL subquery the planner cannot
    /// flatten, so the walk costs an index probe per path, also when statistics are stale, as on a
    /// model loaded in the same transaction.
    fn closure_paths_cte(&self, gtype: Key<'g'>) -> String {
        let role_table = self.rule_table(gtype);
        let max_depth = self.max_hierarchy_level;
        let (link_matches, next_dom) = self.path_step(gtype, "links.dom");
        let link_dom = self.dom_column(gtype, "l");
        let roles_only = if self.is_leafy(gtype) {
            format!(" AND EXISTS (SELECT 1 FROM {role_table} r WHERE r.role = l.member)")
        } else {
            String::new()
        };
        format!(
            "paths(member, role, dom, depth) AS (
                SELECT l.member, l.role, {link_dom}, 1
                FROM {role_table} l WHERE l.member <> l.role{roles_only}
                UNION
                SELECT paths.member, links.role, {next_dom}, paths.depth + 1
                FROM paths, LATERAL (
                    SELECT l.role, {link_dom} AS dom FROM {role_table} l
                    WHERE l.member = paths.role AND l.member <> l.role OFFSET 0
                ) links
                WHERE paths.depth < {max_depth} AND {link_matches}
            )"
        )
    }

    /// `has_link_query` of role definition `gtype`'s closure.
    pub(super) fn closure_has_link_query(&self, gtype: Key<'g'>) -> String {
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
            anchors = self.anchor_subquery(gtype),
            max = self.max_hierarchy_level
        )
    }

    /// `closure_rows` of role definition `gtype`'s closure `alias`, whose reflexive rows (depth 0)
    /// hold in every domain. A leafy definition's members reach the rows of roles through their
    /// anchors `{alias}_a`, one link deeper.
    pub(super) fn closure_table_rows(
        &self,
        gtype: Key<'g'>,
        alias: &str,
        member: Option<&str>,
        role: Option<&str>,
        dom: Option<&str>,
    ) -> ClosureRows {
        let closure_table = self.closure_table(gtype);
        // Role definitions without a domain have closures without one.
        let doms = dom.map(|dom| match self.wildcard(gtype) {
            Some(wildcard) => format!(
                "in ({dom}, {wildcard})",
                wildcard = wildcard.quote_literal()
            ),
            None => format!("= {dom}"),
        });
        let rows_dom = doms
            .as_ref()
            .map(|doms| format!("({alias}.depth = 0 or {alias}.dom {doms})"));
        if !self.is_leafy(gtype) {
            let conditions = [
                member.map(|member| format!("{alias}.member = {member}")),
                role.map(|role| format!("{alias}.role = {role}")),
                rows_dom,
            ]
            .into_iter()
            .flatten()
            .join(" and ");
            return ClosureRows {
                from_clause: format!("{closure_table} {alias}"),
                where_clause: format!("({conditions})"),
                member: format!("{alias}.member"),
                role: format!("{alias}.role"),
            };
        }
        let anchor = format!("{alias}_a");
        let max = self.max_hierarchy_level;
        let conditions = [
            Some(format!(
                "({anchor}.member = {anchor}.anchor or {alias}.depth < {max})"
            )),
            member.map(|member| format!("{anchor}.member = {member}")),
            role.map(|role| format!("{alias}.role = {role}")),
            doms.map(|doms| format!("({anchor}.member = {anchor}.anchor or {anchor}.dom {doms})")),
            rows_dom,
        ]
        .into_iter()
        .flatten()
        .join(" and ");
        ClosureRows {
            from_clause: format!(
                "{anchors} {anchor} join {closure_table} {alias} \
                 on {alias}.member = {anchor}.anchor",
                anchors = self.anchor_subquery(gtype)
            ),
            where_clause: format!("({conditions})"),
            member: format!("{anchor}.member"),
            role: format!("{alias}.role"),
        }
    }
}

/// Updates the closure of role definition `gtype` for the links a statement changed.
pub(super) fn update(
    client: &mut SpiClient,
    model: &Model,
    gtype: Key<'g'>,
    changes: Changes,
) -> Result<(), Error> {
    let tables = &changes.tables();
    if model.is_leafy(gtype) {
        add_new_roles(client, model, gtype, changes)?;
    }
    if !(model.is_tree(gtype) && update_tree_link(client, model, gtype, changes)?) {
        let inserted_only = changes.old_rows.is_none();
        model.run_ivm_stmt(client, IvmStmt::Update, gtype, tables, || {
            model.closure_update_stmt(gtype, tables, inserted_only)
        })?;
    }
    if model.is_leafy(gtype) {
        drop_old_roles(client, model, gtype, changes)?;
    }
    Ok(())
}

/// Updates the closure of tree `gtype` for a statement that removed, added or moved one link, and
/// returns true; false for other statements. In a tree, the pairs a link joins are those of the
/// member and the members below it with the role and the roles above it, each reached by that
/// link only, so they are deleted or inserted as a whole.
fn update_tree_link(
    client: &mut SpiClient,
    model: &Model,
    gtype: Key<'g'>,
    changes: Changes,
) -> Result<bool, Error> {
    if changes.old_count > 1 || changes.new_count > 1 {
        return Ok(false);
    }
    let links = [
        (changes.old_rows, TreeLinkMode::Delete),
        (changes.new_rows, TreeLinkMode::Insert),
    ];
    links
        .into_iter()
        .filter_map(|(rows, mode)| Some((rows?, mode)))
        .try_for_each(|(rows, mode)| {
            model.run_ivm_stmt(client, IvmStmt::TreeLink(mode), gtype, &[rows], || {
                model.update_tree_link_stmt(gtype, rows, mode)
            })
        })?;
    Ok(true)
}

/// Adds the rows of the roles that just got their first member in leafy `gtype`, before the closure
/// update, which reads them for the members reaching those roles: a role reaches the roles it
/// links to and what they reach, whose rows they have had as roles before. A role whose links the
/// statement changed is then recomputed with the other members it changed.
fn add_new_roles(
    client: &mut SpiClient,
    model: &Model,
    gtype: Key<'g'>,
    changes: Changes,
) -> Result<(), Error> {
    let Some(new_rows) = changes.new_rows else {
        return Ok(());
    };
    model.run_ivm_stmt(client, IvmStmt::NewRoles, gtype, &[new_rows], || {
        model.new_role_rows_stmt(gtype, new_rows)
    })
}

/// Drops the rows of the roles that lost their last member in leafy `gtype`, after the closure
/// update, and their depth-0 rows unless a rule holds the value.
fn drop_old_roles(
    client: &mut SpiClient,
    model: &Model,
    gtype: Key<'g'>,
    changes: Changes,
) -> Result<(), Error> {
    let Some(old_rows) = changes.old_rows else {
        return Ok(());
    };
    let links = model.rule_table(gtype);
    let delete_role_rows_stmt = format!(
        "DELETE FROM {closure_table} c USING (
            SELECT DISTINCT t.role FROM {old_rows} t
            WHERE NOT EXISTS (SELECT 1 FROM {links} l WHERE l.role = t.role)
        ) r
        WHERE c.member = r.role AND c.depth > 0",
        closure_table = model.closure_table(gtype)
    );
    // As for reflexive rows (see `refresh`); the lock of the depth-0 rows deletes the deeper ones.
    let fixed_snapshot = crate::pg::fixed_snapshot();
    if fixed_snapshot {
        return model.run_ivm_stmt(client, IvmStmt::OldRoles, gtype, &[old_rows], || {
            delete_role_rows_stmt
        });
    }
    let [lock, delete] =
        model.closure_reflexive_delete_stmts(gtype, &format!("SELECT t.role FROM {old_rows} t"));
    let lock = format!("WITH role_rows AS ({delete_role_rows_stmt}) {lock}");
    [
        (IvmStmt::OldRolesLock, lock),
        (IvmStmt::OldRolesSelf, delete),
    ]
    .into_iter()
    .try_for_each(|(stmt, sql)| model.run_ivm_stmt(client, stmt, gtype, &[old_rows], || sql))
}
