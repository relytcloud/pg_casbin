//! Incremental view maintenance of the tables derived from role links, which make enforce fast:
//! each role definition's transitive closure (`pgcasbin._role_closure_<model>__<gtype>`), and subject
//! levels (`pgcasbin._subject_level_<model>`) for subjectPriority models.
//!
//! A statement trigger on the rule tables reads the changed links from its transition tables and
//! recomputes only the closure rows those changes can affect, at a cost that follows the rows
//! recomputed rather than the size of the model. Concurrent updates lock the nodes they touch
//! (rows of `pgcasbin._role_node_<model>__<gtype>`), so only overlapping ones wait for each other.

use crate::Error;
use crate::model::{Effect, Key, Model, PType, RoleDefinition};
use crate::pg::Quote;
use itertools::Itertools;
use pgrx::prelude::*;
use pgrx::spi::{OwnedPreparedStatement, SpiClient};
use std::rc::Rc;

/// Keeps role closures and subject levels current after a statement on the rule table of the
/// model and rule type the trigger's arguments name. Changes are read from the transition tables,
/// of an UPDATE only the rows whose fields changed; TRUNCATE has none and rebuilds what the rule
/// type's rules derive.
// Named with a leading underscore like pg_casbin's other internal functions; pg_trigger has no
// name option.
#[pg_trigger(
    sql = "CREATE FUNCTION \"_rule_changed\"() RETURNS TRIGGER LANGUAGE c AS 'MODULE_PATHNAME', '@FUNCTION_NAME@';"
)]
fn rule_changed<'a>(
    trigger: &'a PgTrigger<'a>,
) -> Result<Option<PgHeapTuple<'a, AllocatedByPostgres>>, Error> {
    let [model, ptype] = &trigger.extra_args()?[..] else {
        unreachable!("rule triggers name their model and rule type");
    };
    let ptype: PType = ptype.parse().expect("rule triggers name a rule type");
    let Some(c) = Model::new_from_cached(model)? else {
        return Ok(None);
    };
    let (new_rows, old_rows) = (
        trigger.new_transition_table_name()?,
        trigger.old_transition_table_name()?,
    );
    // An UPDATE that leaves rows' fields as they were, of extra columns say, changes nothing that
    // checks read.
    let fields = c.field_columns(ptype).join(", ");
    let rows_not_in = |rows: &str, other: &str| {
        format!("(SELECT {fields} FROM {rows} EXCEPT SELECT {fields} FROM {other})")
    };
    let (new_rows, old_rows) = match (new_rows, old_rows) {
        (Some(new), Some(old)) => (Some(rows_not_in(new, old)), Some(rows_not_in(old, new))),
        (new, old) => (new.map(str::to_owned), old.map(str::to_owned)),
    };
    let tables: Vec<&str> = [&new_rows, &old_rows]
        .into_iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let truncated = Changes {
        ptypes: &[ptype],
        tables: &[],
        new_rows: None,
        old_rows: None,
    };
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), Error> {
        if tables.is_empty() {
            return refresh(client, model, Some(truncated));
        }
        unsafe {
            pg_sys::SPI_register_trigger_data(
                trigger.trigger_data() as *const pg_sys::TriggerData as *mut pg_sys::TriggerData
            );
        }
        let changed_rows = tables
            .iter()
            .map(|t| format!("SELECT 1 FROM {t}"))
            .join(" UNION ALL ");
        let changed = client
            .select(&format!("SELECT EXISTS ({changed_rows})"), Some(1), &[])?
            .first()
            .get_one::<bool>()?
            .unwrap_or_default();
        if !changed {
            return Ok(());
        }
        let changes = Changes {
            ptypes: &[ptype],
            tables: &tables,
            new_rows: new_rows.as_deref(),
            old_rows: old_rows.as_deref(),
        };
        refresh(client, model, Some(changes))
    })?;
    Ok(None)
}

/// What a statement on rule tables changed: the rule types, its transition tables (none for
/// TRUNCATE), and of those the ones of new and of old rows.
#[derive(Clone, Copy)]
pub(crate) struct Changes<'a> {
    ptypes: &'a [PType],
    tables: &'a [&'a str],
    new_rows: Option<&'a str>,
    old_rows: Option<&'a str>,
}

/// Brings `model`'s role closures and subject levels up to date and notifies listeners. Only the
/// closure rows `changed` can affect are recomputed; changes without transition tables rebuild
/// the closures of their rule types, and None rebuilds everything.
pub(crate) fn refresh(
    client: &mut SpiClient,
    model: &str,
    changed: Option<Changes>,
) -> Result<(), Error> {
    let Some(c) = Model::new_from_cached(model)? else {
        return Ok(());
    };
    let mut g_changed = false;
    for gtype in c
        .role_types()
        .map(|(gtype, _)| gtype)
        .filter(|gtype| {
            changed.is_none_or(|ch| {
                // A truncated policy table leaves self rows of its values to drop.
                let truncated_values = ch.tables.is_empty()
                    && c.reflexive_columns(*gtype)
                        .iter()
                        .any(|&(p, _)| ch.ptypes.contains(&p.into()));
                ch.ptypes.contains(&(*gtype).into()) || truncated_values
            })
        })
        .inspect(|gtype| {
            g_changed |= *gtype == Key::default();
        })
    {
        let tables = changed.map(|c| c.tables).filter(|t| !t.is_empty());
        let inserted_only = changed.is_some_and(|c| c.old_rows.is_none());
        let rebuild = lock_closure(client, &c, gtype, tables)?;
        match tables.filter(|_| !rebuild) {
            Some(tables) => {
                let changes = changed.expect("transition tables come with changes");
                if c.is_deep(gtype) {
                    let update = c.ivm_plan(client, "paths", gtype, tables, &[], || {
                        c.path_update_stmt(gtype, tables, changes.new_rows)
                    })?;
                    client.update(&*update, None, &[])?;
                    continue;
                }
                let tree = c.is_tree(gtype);
                if c.is_leafy(gtype) {
                    add_new_roles(client, &c, gtype, changes)?;
                }
                if !(tree && update_tree_link(client, &c, gtype, changes)?) {
                    let update = c.ivm_plan(client, "update", gtype, tables, &[], || {
                        c.closure_update_stmt(gtype, tables, inserted_only)
                    })?;
                    client.update(&*update, None, &[])?;
                }
                if c.is_leafy(gtype) {
                    drop_old_roles(client, &c, gtype, changes)?;
                }
            }
            None => {
                for sql in c.closure_rebuild_stmt_iter(gtype) {
                    client.update(sql.as_str(), None, &[])?;
                }
            }
        }
    }
    // Reflexive rows follow the values of the rules' reflexive columns. Both writes lock the rows
    // they touch, and the delete looks for rules still holding a value in a later statement than
    // its lock, so a concurrent rule with the same value keeps its row or adds it again.
    if let Some(changes) = changed {
        for (gtype, _) in c.role_types() {
            let columns = c.reflexive_columns(gtype);
            let changed_columns: Vec<_> = columns
                .iter()
                .filter(|&&(p, _)| changes.ptypes.contains(&p.into()))
                .collect();
            if changed_columns.is_empty() {
                continue;
            }
            let values_query = |table: &str| {
                changed_columns
                    .iter()
                    .map(|(p, j)| format!("SELECT {} FROM {table}", c.field_columns(*p)[*j]))
                    .join(" UNION ")
            };
            let kind = |what: &str| format!("{what} {}", changes.ptypes.iter().join(","));
            if let Some(new_rows) = changes.new_rows {
                let insert =
                    c.ivm_plan(client, &kind("reflexive"), gtype, &[new_rows], &[], || {
                        if c.is_deep(gtype) {
                            c.path_reflexive_insert_stmt(gtype, &values_query(new_rows))
                        } else {
                            c.reflexive_insert_stmt(gtype, &values_query(new_rows))
                        }
                    })?;
                client.update(&*insert, None, &[])?;
            }
            // Under REPEATABLE READ and SERIALIZABLE the snapshot cannot see a rule committed while
            // waiting for the lock, so rows are left, which still hold.
            let fixed_snapshot =
                unsafe { pg_sys::XactIsoLevel } >= pg_sys::XACT_REPEATABLE_READ as i32;
            if let Some(old_rows) = changes.old_rows.filter(|_| !fixed_snapshot) {
                let [lock, delete] = if c.is_deep(gtype) {
                    c.path_reflexive_delete_stmts(gtype, &values_query(old_rows))
                } else {
                    c.reflexive_delete_stmts(gtype, &values_query(old_rows), &columns)
                };
                for (what, sql) in [("reflexive lock", lock), ("reflexive delete", delete)] {
                    let plan = c.ivm_plan(client, &kind(what), gtype, &[old_rows], &[], || sql)?;
                    client.update(&*plan, None, &[])?;
                }
            }
        }
    }
    if g_changed && c.effects.contains(&Effect::SubjectPriority) {
        for sql in c.subject_levels_stmt_iter() {
            client.update(sql.as_str(), None, &[])?;
        }
    }
    client.update(
        "SELECT pg_notify('casbin_policy', $1)",
        None,
        &[model.into()],
    )?;
    Ok(())
}

/// A prepared closure maintenance statement and the pages of the tables it reads when prepared.
pub(crate) struct IvmPlan {
    statement: Rc<OwnedPreparedStatement>,
    pages: Vec<(pg_sys::Oid, pg_sys::BlockNumber)>,
}

impl IvmPlan {
    /// Whether a table it reads has more than doubled. The planner takes a table never analyzed
    /// for at least 10 pages.
    fn outgrown(&self) -> bool {
        self.pages
            .iter()
            .any(|&(oid, pages)| relation_pages(oid) > 2 * pages.max(10))
    }
}

/// The pages of relation `oid` now.
fn relation_pages(oid: pg_sys::Oid) -> pg_sys::BlockNumber {
    unsafe {
        let rel = pg_sys::relation_open(oid, pg_sys::AccessShareLock as pg_sys::LOCKMODE);
        let pages = pg_sys::RelationGetNumberOfBlocksInFork(rel, pg_sys::ForkNumber::MAIN_FORKNUM);
        pg_sys::relation_close(rel, pg_sys::NoLock as pg_sys::LOCKMODE);
        pages
    }
}

/// Updates the closure of tree `gtype` for a statement that removed, added or moved one link, and
/// returns true; false for other statements. In a tree, the pairs a link joins are those of the
/// member and the members below it with the role and the roles above it, each reached by that
/// link only, so they are deleted or inserted as a whole.
fn update_tree_link(
    client: &mut SpiClient,
    c: &Model,
    gtype: Key<'g'>,
    changes: Changes,
) -> Result<bool, Error> {
    let count = |rows: Option<&str>| -> Result<i64, Error> {
        let Some(rows) = rows else {
            return Ok(0);
        };
        Ok(client
            .select(&format!("SELECT count(*) FROM {rows} t"), Some(1), &[])?
            .first()
            .get_one::<i64>()?
            .unwrap_or_default())
    };
    if count(changes.old_rows)? > 1 || count(changes.new_rows)? > 1 {
        return Ok(false);
    }
    for (rows, insert) in [(changes.old_rows, false), (changes.new_rows, true)] {
        if let Some(rows) = rows {
            let kind = if insert { "tree insert" } else { "tree delete" };
            let plan = c.ivm_plan(client, kind, gtype, &[rows], &[], || {
                c.tree_link_stmt(gtype, rows, insert)
            })?;
            client.update(&*plan, None, &[])?;
        }
    }
    Ok(true)
}

/// Adds the rows of the roles that just got their first member in leafy `gtype`, before the closure
/// update, which reads them for the members reaching those roles: a role reaches the roles it
/// links to and what they reach, whose rows they have had as roles before. A role whose links the
/// statement changed is then recomputed with the other members it changed.
fn add_new_roles(
    client: &mut SpiClient,
    c: &Model,
    gtype: Key<'g'>,
    changes: Changes,
) -> Result<(), Error> {
    let Some(new_rows) = changes.new_rows else {
        return Ok(());
    };
    let rows = c.ivm_plan(client, "new roles", gtype, &[new_rows], &[], || {
        c.new_role_rows_stmt(gtype, new_rows)
    })?;
    client.update(&*rows, None, &[])?;
    let own = c.ivm_plan(client, "new roles self", gtype, &[new_rows], &[], || {
        c.reflexive_insert_stmt(gtype, &format!("SELECT t.role FROM {new_rows} t"))
    })?;
    client.update(&*own, None, &[])?;
    Ok(())
}

/// Drops the rows of the roles that lost their last member in leafy `gtype`, after the closure
/// update, and their depth-0 rows unless a rule holds the value.
fn drop_old_roles(
    client: &mut SpiClient,
    c: &Model,
    gtype: Key<'g'>,
    changes: Changes,
) -> Result<(), Error> {
    let Some(old_rows) = changes.old_rows else {
        return Ok(());
    };
    let rows = c.ivm_plan(client, "old roles", gtype, &[old_rows], &[], || {
        let links = c.rule_table(gtype);
        format!(
            "DELETE FROM {closure_table} c USING (
                SELECT DISTINCT t.role FROM {old_rows} t
                WHERE NOT EXISTS (SELECT 1 FROM {links} l WHERE l.role = t.role)
            ) r
            WHERE c.member = r.role AND c.depth > 0",
            closure_table = c.closure_table(gtype)
        )
    })?;
    client.update(&*rows, None, &[])?;
    // As for reflexive rows (see `refresh`).
    let fixed_snapshot = unsafe { pg_sys::XactIsoLevel } >= pg_sys::XACT_REPEATABLE_READ as i32;
    if !fixed_snapshot {
        let columns = c.reflexive_columns(gtype);
        let [lock, delete] =
            c.reflexive_delete_stmts(gtype, &format!("SELECT t.role FROM {old_rows} t"), &columns);
        for (what, sql) in [("old roles lock", lock), ("old roles self", delete)] {
            let plan = c.ivm_plan(client, what, gtype, &[old_rows], &[], || sql)?;
            client.update(&*plan, None, &[])?;
        }
    }
    Ok(())
}

/// Closure updates touching more nodes than this lock the whole role definition instead.
const NODE_LOCK_LIMIT: i64 = 10_000;

/// Locks, until commit, what the closure update of role definition `gtype` for a statement's
/// transition `tables` reads and writes, so that concurrent updates touching the same nodes of the
/// same domain run one after the other and the later one sees the earlier one's links. Returns
/// whether the closure is to be rebuilt rather than updated: without tables, or when links of a
/// wildcard domain changed, which every domain's closure rows may follow. Rebuilds, large updates
/// and g of a subjectPriority model, whose subject levels read all of g, lock the closure table in
/// SHARE ROW EXCLUSIVE mode. Other updates lock it in ROW EXCLUSIVE mode, which only those
/// exclude, so wildcard links and closure rows they read cannot change, and the `role_node` rows
/// of their nodes in the changed domains: FOR UPDATE where they rewrite closure rows, FOR KEY
/// SHARE where they reuse them. Nodes are listed and locked again until their set stops changing,
/// as waiting for a lock may have let another update change it. Under REPEATABLE READ and
/// SERIALIZABLE the snapshot cannot see what was waited for, so a busy lock is a serialization
/// failure instead.
fn lock_closure(
    client: &mut SpiClient,
    c: &Model,
    gtype: Key<'g'>,
    tables: Option<&[&str]>,
) -> Result<bool, Error> {
    let fixed_snapshot = unsafe { pg_sys::XactIsoLevel } >= pg_sys::XACT_REPEATABLE_READ as i32;
    let raise_conflict = || -> ! {
        crate::pg::raise_serialization_failure(Error::ConcurrentRoleChange(c.name.clone()))
    };
    let closure = client
        .select(
            "SELECT $1::pg_catalog.regclass::pg_catalog.oid",
            Some(1),
            &[c.closure_table(gtype).as_str().into()],
        )?
        .first()
        .get_one::<pg_sys::Oid>()?
        .expect("the closure table exists");
    let lock_table = |mode: u32| unsafe {
        let mode = mode as pg_sys::LOCKMODE;
        if fixed_snapshot {
            if !pg_sys::ConditionalLockRelationOid(closure, mode) {
                raise_conflict();
            }
        } else {
            pg_sys::LockRelationOid(closure, mode);
        }
    };
    let lock_whole_table = || lock_table(pg_sys::ShareRowExclusiveLock);
    let Some(tables) = tables else {
        lock_whole_table();
        return Ok(true);
    };
    if let Some(wildcard) = c.wildcard(gtype) {
        let wildcard_links = tables
            .iter()
            .map(|t| format!("SELECT 1 FROM {t} WHERE dom = {}", wildcard.quoted()))
            .join(" UNION ALL ");
        let wildcard_changed = client
            .select(&format!("SELECT EXISTS ({wildcard_links})"), Some(1), &[])?
            .first()
            .get_one::<bool>()?
            .unwrap_or_default();
        if wildcard_changed {
            lock_whole_table();
            return Ok(true);
        }
    }
    if gtype == Key::default() && c.effects.contains(&Effect::SubjectPriority) {
        lock_whole_table();
        return Ok(false);
    }
    // A round lists the nodes and, if there are at most `limit`, locks them; it returns their
    // count and a digest of their set.
    let kind = if fixed_snapshot {
        "lock skip locked"
    } else {
        "lock"
    };
    let round = c.ivm_plan(
        client,
        kind,
        gtype,
        tables,
        &[PgOid::from(pg_sys::INT8OID)],
        || c.lock_nodes_stmt(gtype, tables, fixed_snapshot),
    )?;
    let mut lock_round = |limit: i64| -> Result<(i64, Option<String>), Error> {
        let row = client.update(&*round, Some(1), &[limit.into()])?;
        let (nodes, digest, locked) = row.first().get_three::<i64, String, i64>()?;
        let nodes = nodes.unwrap_or_default();
        if fixed_snapshot && nodes <= limit && locked.unwrap_or_default() < nodes {
            raise_conflict();
        }
        Ok((nodes, digest))
    };
    // Above the limit the first round locks nothing, so that a large update takes the table lock
    // without holding a weaker one it would have to upgrade.
    let (nodes, mut digest) = lock_round(NODE_LOCK_LIMIT)?;
    if nodes > NODE_LOCK_LIMIT {
        lock_whole_table();
        return Ok(false);
    }
    lock_table(pg_sys::RowExclusiveLock);
    // Done once a round that locks nothing lists the nodes already locked.
    loop {
        let (_, now) = lock_round(-1)?;
        if now == digest {
            return Ok(false);
        }
        digest = lock_round(i64::MAX)?.1;
    }
}

impl Model {
    /// The column list and the values of a row of role definition `gtype`'s closure: member, role
    /// and depth as `values` gives them, and the domain `dom` if the closure has one.
    fn closure_insert_row(
        &self,
        gtype: Key<'g'>,
        values: &str,
        dom: &str,
    ) -> (&'static str, String) {
        if self.role(gtype).is_some_and(RoleDefinition::has_domain) {
            ("member, role, depth, dom", format!("{values}, {dom}"))
        } else {
            ("member, role, depth", values.to_owned())
        }
    }

    /// The statement `kind` of closure maintenance for role definition `gtype` and the transition
    /// `tables` a trigger registered, prepared from `sql` on first use and kept with the cached
    /// model, as planning these statements costs more than running them for small changes.
    /// Postgres plans them again after DDL or ANALYZE on the tables they read; they are prepared
    /// again here once one of those has grown well past its size when they were, as a plan for a
    /// near-empty table scans it where an index would find the few rows wanted.
    fn ivm_plan(
        &self,
        client: &SpiClient,
        kind: &str,
        gtype: Key<'g'>,
        tables: &[&str],
        args: &[PgOid],
        sql: impl FnOnce() -> String,
    ) -> Result<Rc<OwnedPreparedStatement>, Error> {
        let key = format!("{kind} {gtype} {}", tables.join(" "));
        if let Some(plan) = self.ivm_plans.borrow().get(&key)
            && !plan.outgrown()
        {
            return Ok(plan.statement.clone());
        }
        let mut pages = vec![];
        for table in self.ivm_tables(gtype) {
            let oid = client
                .select(
                    "SELECT $1::pg_catalog.regclass::pg_catalog.oid",
                    Some(1),
                    &[table.as_str().into()],
                )?
                .first()
                .get_one::<pg_sys::Oid>()?
                .expect("the table exists");
            pages.push((oid, relation_pages(oid)));
        }
        let statement = Rc::new(client.prepare_mut(sql().as_str(), args)?.keep());
        self.ivm_plans.borrow_mut().insert(
            key,
            IvmPlan {
                statement: statement.clone(),
                pages,
            },
        );
        Ok(statement)
    }

    /// The tables closure maintenance of role definition `gtype` reads: its closure, its nodes, its
    /// links, and the rules whose values have reflexive closure rows.
    fn ivm_tables(&self, gtype: Key<'g'>) -> Vec<String> {
        [
            self.closure_table(gtype),
            self.node_table(gtype),
            self.rule_table(gtype),
        ]
        .into_iter()
        .chain(self.is_deep(gtype).then(|| self.path_table(gtype)))
        .chain(
            self.reflexive_columns(gtype)
                .into_iter()
                .map(|(p, _)| self.rule_table(p))
                .unique(),
        )
        .collect()
    }

    /// Creates the model's materialized tables, as (table, statement): per role definition, its
    /// closure, its lockable nodes and the paths of a deep tree, and the subject levels of a
    /// subjectPriority model.
    pub fn create_materialized_table_stmt_iter(&self) -> impl Iterator<Item = (String, String)> {
        gen move {
            for (gtype, role) in self.role_types() {
                let (closure_table, node_table) =
                    (self.closure_table(gtype), self.node_table(gtype));
                let dom_def = if role.has_domain() {
                    "dom text NOT NULL,"
                } else {
                    ""
                };
                // Reflexive rows (depth 0) hold in every domain; they are stored in domain ''.
                yield (
                    closure_table.clone(),
                    format!(
                        "CREATE TABLE {closure_table} (
                        member text NOT NULL,
                        role text NOT NULL,
                        {dom_def}
                        depth int NOT NULL CHECK (depth >= 0),
                        {acyclic}
                        PRIMARY KEY ({closure_key})
                    )",
                        closure_key = self.closure_key_columns(gtype),
                        acyclic = if self.is_tree(gtype) {
                            "CONSTRAINT acyclic CHECK (member <> role OR depth = 0),".to_owned()
                        } else {
                            String::new()
                        }
                    ),
                );
                let node_key = if role.has_domain() {
                    "dom, member"
                } else {
                    "member"
                };
                yield (
                    node_table.clone(),
                    format!(
                        "CREATE TABLE {node_table} (
                        {dom_def}
                        member text NOT NULL,
                        PRIMARY KEY ({node_key})
                    )"
                    ),
                );
                if self.is_deep(gtype) {
                    yield (self.path_table(gtype), self.create_path_table_stmt(gtype));
                }
            }
            if self.effects.contains(&Effect::SubjectPriority) {
                let has_domain = self
                    .role(Key::default())
                    .is_some_and(RoleDefinition::has_domain);
                let (dom_def, level_key) = if has_domain {
                    ("dom text NOT NULL,", "dom, name")
                } else {
                    ("", "name")
                };
                let subject_levels = self.subject_level_table();
                yield (
                    subject_levels.clone(),
                    format!(
                        "CREATE TABLE {subject_levels} (
                        {dom_def}
                        name text NOT NULL,
                        level int NOT NULL,
                        PRIMARY KEY ({level_key})
                    )"
                    ),
                );
            }
        }
    }

    /// Statements that recompute the whole closure of role definition `gtype`.
    pub fn closure_rebuild_stmt_iter(&self, gtype: Key<'g'>) -> impl Iterator<Item = String> {
        gen move {
            // A deep tree keeps paths in place of closure rows.
            if self.is_deep(gtype) {
                for stmt in self.path_rebuild_stmt_iter(gtype) {
                    yield stmt;
                }
                return;
            }
            let closure_table = self.closure_table(gtype);
            let paths = self.closure_paths_cte(gtype);
            let (insert_columns, insert_values) =
                self.closure_insert_row(gtype, "member, role, min(depth)", "dom");
            yield format!("DELETE FROM {closure_table}");
            yield format!(
                "INSERT INTO {closure_table} ({insert_columns})
                WITH RECURSIVE {paths}
                SELECT {insert_values}
                FROM paths
                WHERE member <> role
                GROUP BY dom, member, role"
            );
            if let Some(values_query) = self.self_values_query(gtype) {
                yield self.reflexive_insert_stmt(gtype, &values_query);
            }
        }
    }

    /// The values role definition `gtype` keeps depth-0 closure rows for: those of
    /// `reflexive_values_query`, and if it is leafy, every role, which its members reach the
    /// closure rows of through their anchors (see `Model::anchor_source`).
    pub fn self_values_query(&self, gtype: Key<'g'>) -> Option<String> {
        let reflexive = self.reflexive_values_query(gtype);
        if !self.is_leafy(gtype) {
            return reflexive;
        }
        let roles = format!("SELECT role FROM {}", self.rule_table(gtype));
        Some(format!(
            "{} UNION {roles}",
            reflexive.unwrap_or_else(|| "SELECT ''".to_owned())
        ))
    }

    /// The values of role definition `gtype`'s reflexive columns in all rules, and '', the value
    /// of every field of the empty rule that checks read when there are no rules; None if it has
    /// no reflexive columns.
    pub fn reflexive_values_query(&self, gtype: Key<'g'>) -> Option<String> {
        let columns = self.reflexive_columns(gtype);
        (!columns.is_empty()).then(|| {
            std::iter::once("SELECT ''".to_owned())
                .chain(columns.iter().map(|&(p, j)| {
                    format!(
                        "SELECT {column} FROM {rule_table}",
                        column = self.field_columns(p)[j],
                        rule_table = self.rule_table(p)
                    )
                }))
                .join(" UNION ")
        })
    }

    /// Adds reflexive closure rows (member = role, depth 0) of role definition `gtype` for the
    /// values `values_query` selects: joined by a check, they let a request field equal to a rule field
    /// match it. They hold in every domain, so they are stored in domain ''. Existing ones are
    /// locked against a concurrent delete (see `reflexive_delete_stmts`); all in value order, as the
    /// delete locks them.
    pub fn reflexive_insert_stmt(&self, gtype: Key<'g'>, values_query: &str) -> String {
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
    /// `values_query` selects that no rule holds in a reflexive column (`columns`) any more: one
    /// locking the rows in value order, and one deleting them, which in READ COMMITTED sees the
    /// rules a concurrent insert committed while it waited for the lock. '' stays.
    pub fn reflexive_delete_stmts(
        &self,
        gtype: Key<'g'>,
        values_query: &str,
        columns: &[(Key<'p'>, usize)],
    ) -> [String; 2] {
        let closure_table = self.closure_table(gtype);
        let rows = format!(
            "{closure_dom} = '' AND c.depth = 0 AND c.member <> '' AND c.member IN ({values_query})",
            closure_dom = self.dom_column(gtype, "c")
        );
        let roles_held = self.is_leafy(gtype).then(|| {
            format!(
                " AND NOT EXISTS (SELECT 1 FROM {links} l WHERE l.role = c.member)",
                links = self.rule_table(gtype)
            )
        });
        let held = columns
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
            format!("SELECT 1 FROM {closure_table} c WHERE {rows} ORDER BY c.member FOR UPDATE"),
            format!("DELETE FROM {closure_table} c WHERE {rows}{held}"),
        ]
    }

    /// Inserts the rows of the roles of `new_rows` of leafy `gtype` that have none: each just got
    /// its first member, or is a root. A role reaches the roles it links to, and what those reach.
    fn new_role_rows_stmt(&self, gtype: Key<'g'>, new_rows: &str) -> String {
        let links = self.rule_table(gtype);
        let closure_table = self.closure_table(gtype);
        let (link_dom, closure_dom) = (self.dom_column(gtype, "l"), self.dom_column(gtype, "c"));
        let (step, dom) = match self.wildcard(gtype).map(Quote::quoted) {
            Some(w) => (
                format!("({closure_dom} = {link_dom} OR {closure_dom} = {w} OR {link_dom} = {w})"),
                format!("CASE WHEN {link_dom} = {w} THEN {closure_dom} ELSE {link_dom} END"),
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
        format!(
            "WITH roles AS (
                SELECT DISTINCT t.role FROM {new_rows} t
                WHERE NOT EXISTS (SELECT 1 FROM {closure_table} c WHERE c.member = t.role AND c.depth > 0)
            )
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
            ON CONFLICT DO NOTHING",
            max = self.max_hierarchy_level
        )
    }

    /// Deletes (or, with `insert`, inserts) the closure rows of tree `gtype` that the one link of
    /// `rows` makes: from its member and every member below it, to its role and every role above
    /// it. The closure rows read are those of other links, unchanged by the statement. A link
    /// closing a cycle makes a member its own role, which the closure's check rejects.
    fn tree_link_stmt(&self, gtype: Key<'g'>, rows: &str, insert: bool) -> String {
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
                    "SELECT l.role, 1 FROM {links} l
                    WHERE l.member = t.role AND {parent_dom} = {link_dom} AND l.member <> l.role
                    UNION ALL
                    SELECT c.role, 1 + c.depth FROM {links} l, {closure_table} c
                    WHERE l.member = t.role AND {parent_dom} = {link_dom} AND l.member <> l.role
                    AND c.member = l.role AND {closure_dom} = {link_dom} AND c.depth > 0"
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
        if insert {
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
        } else {
            format!(
                "DELETE FROM {closure_table} c USING {pairs}
                WHERE c.member = below.member AND c.role = above.role
                AND {closure_dom} = {link_dom} AND c.depth > 0"
            )
        }
    }

    /// Updates the closure of role definition `gtype` after a statement changed links of concrete
    /// domains (not a wildcard one), given its transition tables. Only the closure rows of the
    /// changed links' domains, and in each of the changed members and every member reaching one of
    /// them, can change. Their paths are walked along their own links of that domain (or the
    /// wildcard one) until they leave that set, and continue with the unchanged closure rows of the
    /// member they leave it at, so the cost follows the rows recomputed, not the size of the model.
    /// A path takes the domain of its first concrete link, so paths of wildcard links only stay
    /// wildcard rows, which do not change; `target` is the domain whose rows a path is for.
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
        let wildcard = self.wildcard(gtype).map(Quote::quoted);
        // Domains a path for `target` may step through, and its domain after a step into `next`.
        let dom_filter = |target: &str| match &wildcard {
            Some(w) => format!("IN ({target}, {w})"),
            None => format!("= {target}"),
        };
        let next_dom = |path: &str, next: &str| match &wildcard {
            Some(w) => format!("CASE WHEN {path} = {w} THEN {next} ELSE {path} END"),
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

    /// The `changed` and `affected` CTEs of a closure update, as (member, dom): the members of the
    /// links a statement changed in their links' domains ('' without one), and in each domain those
    /// members with every member that reaches one of them there or through wildcard links.
    fn affected_ctes(&self, gtype: Key<'g'>, transition_tables: &[&str]) -> String {
        let closure_table = self.closure_table(gtype);
        let reaching_dom_filter = match self.wildcard(gtype) {
            Some(w) => format!("IN (changed.dom, {})", w.quoted()),
            None => "= changed.dom".to_owned(),
        };
        let link_dom = self.dom_column(gtype, "t");
        let closure_dom = self.dom_column(gtype, "c");
        let changed_links = transition_tables
            .iter()
            .map(|table| format!("SELECT t.member, {link_dom} FROM {table} t"))
            .join(" UNION ");
        format!(
            "changed(member, dom) AS (
                {changed_links}
            ), affected(member, dom) AS (
                SELECT member, dom FROM changed
                UNION
                SELECT c.member, changed.dom FROM changed, LATERAL (
                    SELECT member FROM {closure_table} c
                    WHERE c.role = changed.member AND {closure_dom} {reaching_dom_filter} OFFSET 0
                ) c
            )"
        )
    }

    /// One round of node locking for a closure update. The nodes it touches, per changed domain,
    /// are its affected members, whose closure rows it rewrites, and the members their links lead to
    /// outside them, whose closure rows it reuses; two updates can interfere only if one rewrites a
    /// node the other touches in the same domain. With at most $1 nodes, adds their missing
    /// `role_node` rows, which other updates wait for until commit like for a lock, and locks the
    /// others in (dom, member) order: FOR UPDATE if rewritten, else FOR KEY SHARE; with
    /// `skip_locked`, a row another transaction holds is skipped rather than waited for. Returns the
    /// node count, a digest of the node set and the rows locked or added.
    fn lock_nodes_stmt(
        &self,
        gtype: Key<'g'>,
        transition_tables: &[&str],
        skip_locked: bool,
    ) -> String {
        let role_table = self.rule_table(gtype);
        let affected = if self.is_deep(gtype) {
            self.path_affected_ctes(gtype, transition_tables)
        } else {
            self.affected_ctes(gtype, transition_tables)
        };
        let node_table = self.node_table(gtype);
        let node_dom = self.dom_column(gtype, "n");
        let node_columns = if self.role(gtype).is_some_and(RoleDefinition::has_domain) {
            "dom, member"
        } else {
            "member"
        };
        let wait = if skip_locked { " SKIP LOCKED" } else { "" };
        let link_dom = self.dom_column(gtype, "l");
        let dom_filter = match self.wildcard(gtype) {
            Some(w) => format!("IN (affected.dom, {})", w.quoted()),
            None => "= affected.dom".to_owned(),
        };
        // Each node row is locked by a LATERAL lookup the planner cannot turn into a join on its
        // poor estimate of `nodes`, in the order of the sorted nodes.
        // A leafy definition's role gains or loses its rows, in every domain, with its first or last
        // member, from the rows of the roles it links to. Updates changing the links of a node, or
        // the links to it, lock it in domain '' too, and the roles it links to as reused.
        let changed_roles = if self.is_leafy(gtype) {
            let role_table = self.rule_table(gtype);
            let link_dom = self.dom_column(gtype, "l");
            transition_tables
                .iter()
                .map(|table| {
                    format!(
                        " UNION SELECT '', t.member, true FROM {table} t
                        UNION SELECT '', t.role, true FROM {table} t
                        UNION SELECT l.dom, l.role, false FROM {table} t, LATERAL (
                            SELECT {link_dom} AS dom, l.role FROM {role_table} l
                            WHERE l.member = t.role AND l.member <> l.role OFFSET 0
                        ) l"
                    )
                })
                .join("")
        } else {
            String::new()
        };
        let lock_nodes = |rewritten: &str, strength: &str| {
            format!(
                "SELECT 1 FROM (
                    SELECT dom, member FROM nodes
                    WHERE (SELECT small FROM size) AND rewritten = {rewritten}
                    ORDER BY dom, member
                ) k, LATERAL (
                    SELECT 1 FROM {node_table} n
                    WHERE {node_dom} = k.dom AND n.member = k.member
                    OFFSET 0 FOR {strength}{wait}
                ) n"
            )
        };
        let (rewrite, reuse) = (
            lock_nodes("true", "UPDATE"),
            lock_nodes("false", "KEY SHARE"),
        );
        format!(
            "WITH RECURSIVE {affected}, nodes(dom, member, rewritten) AS MATERIALIZED (
                SELECT dom, member, true FROM affected{changed_roles}
                UNION
                SELECT affected.dom, l.role, false FROM affected, LATERAL (
                    SELECT l.role FROM {role_table} l
                    WHERE l.member = affected.member AND l.member <> l.role AND {link_dom} {dom_filter} OFFSET 0
                ) l
                WHERE ((affected.dom, l.role) IN (SELECT dom, member FROM affected)) IS NOT TRUE
            ), size AS (
                SELECT count(*) AS nodes, count(*) <= $1 AS small FROM nodes
            ), added AS (
                INSERT INTO {node_table} ({node_columns})
                SELECT {node_columns} FROM nodes WHERE (SELECT small FROM size)
                ORDER BY dom, member
                ON CONFLICT DO NOTHING
                RETURNING 1
            ), rewrite AS (
                {rewrite}
            ), reuse AS (
                {reuse}
            )
            SELECT (SELECT nodes FROM size),
                (SELECT pg_catalog.md5(pg_catalog.string_agg(dom || ':' || member || ':' || rewritten, ',' ORDER BY dom, member)) FROM nodes),
                (SELECT count(*) FROM added) + (SELECT count(*) FROM rewrite) + (SELECT count(*) FROM reuse)"
        )
    }

    /// Whether a path in domain `paths.dom` may continue with a link in domain `step_dom`, and its
    /// domain after the step. With a wildcard domain W, a path may mix W-links with links of one
    /// concrete domain.
    fn path_step(&self, gtype: Key<'g'>, step_dom: &str) -> (String, String) {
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

    /// Statements that recompute the subject levels the way casbin-go orders subjects: BFS levels
    /// from the roots of g per literal domain; with several paths the deepest wins; members never
    /// reached from a root (cycles) get level 1.
    fn subject_levels_stmt_iter(&self) -> impl Iterator<Item = String> {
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
