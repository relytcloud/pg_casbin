//! Locks of concurrent role updates: on the nodes they touch, rows of
//! `pgcasbin._role_node_<model>__<gtype>`, so only overlapping ones wait for each other.

use crate::Error;
use crate::model::{Effect, Key, Model, RoleDefinition};
use crate::pg::Quote;
use itertools::Itertools;
use pgrx::prelude::*;
use pgrx::spi::SpiClient;

/// How to bring a role definition's derived rows up to date after a statement.
pub enum IvmMode {
    /// Recompute the rows the changed links can affect.
    Update,
    /// Recompute all rows.
    Rebuild,
}

/// Closure updates touching more nodes than this lock the whole role definition instead.
const NODE_LOCK_LIMIT: i64 = 10_000;

/// Locks, until commit, what updating role definition `gtype` for transition `tables` reads and
/// writes, so concurrent updates of the same nodes in the same domain run in turn. Returns whether
/// to update or rebuild.
///
/// The closure table's lock stands for the whole definition, also for a deep tree:
/// - SHARE ROW EXCLUSIVE for rebuilds, updates of over `NODE_LOCK_LIMIT` nodes, and g of a
///   subjectPriority model, whose subject levels read all of g.
/// - ROW EXCLUSIVE otherwise, which keeps those out, plus the rows of the touched nodes (see
///   `lock_nodes_stmt`), listed and locked again until their set stops changing, as waiting may
///   let others change it.
///
/// Under REPEATABLE READ and SERIALIZABLE the snapshot cannot see what was waited for, so a busy
/// lock raises a serialization failure instead.
pub fn lock_update(
    client: &mut SpiClient,
    c: &Model,
    gtype: Key<'g'>,
    tables: Option<&[&str]>,
) -> Result<IvmMode, Error> {
    let fixed_snapshot = unsafe { pg_sys::XactIsoLevel } >= pg_sys::XACT_REPEATABLE_READ as i32;
    let raise_conflict = || -> ! {
        crate::pg::raise_serialization_failure(Error::ConcurrentRoleChange(c.name.clone()))
    };
    let closure_table_oid = crate::pg::relation_oid(&c.closure_table(gtype));
    let lock_closure_table = |mode: u32| unsafe {
        let mode = mode as pg_sys::LOCKMODE;
        if fixed_snapshot {
            if !pg_sys::ConditionalLockRelationOid(closure_table_oid, mode) {
                raise_conflict();
            }
        } else {
            pg_sys::LockRelationOid(closure_table_oid, mode);
        }
    };

    // TRUNCATE or a full refresh: rebuild under the table lock.
    let Some(tables) = tables else {
        lock_closure_table(pg_sys::ShareRowExclusiveLock);
        return Ok(IvmMode::Rebuild);
    };

    // Wildcard links changed: rows of any domain may follow, so rebuild under the table lock.
    if let Some(wildcard) = c.wildcard(gtype) {
        let check = c.ivm_plan(client, "wildcard", gtype, tables, &[], || {
            let wildcard_links = tables
                .iter()
                .map(|t| format!("SELECT 1 FROM {t} WHERE dom = {}", wildcard.quoted()))
                .join(" UNION ALL ");
            format!("SELECT EXISTS ({wildcard_links})")
        })?;
        let wildcard_changed = client
            .select(&*check, Some(1), &[])?
            .first()
            .get_one::<bool>()?
            .unwrap_or_default();
        if wildcard_changed {
            lock_closure_table(pg_sys::ShareRowExclusiveLock);
            return Ok(IvmMode::Rebuild);
        }
    }

    // Subject levels are recomputed from all of g, so update under the table lock.
    if gtype == Key::default() && c.effects.contains(&Effect::SubjectPriority) {
        lock_closure_table(pg_sys::ShareRowExclusiveLock);
        return Ok(IvmMode::Update);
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
        lock_closure_table(pg_sys::ShareRowExclusiveLock);
        return Ok(IvmMode::Update);
    }
    lock_closure_table(pg_sys::RowExclusiveLock);
    // Done once a round that locks nothing lists the nodes already locked.
    loop {
        let (_, now) = lock_round(-1)?;
        if now == digest {
            return Ok(IvmMode::Update);
        }
        digest = lock_round(i64::MAX)?.1;
    }
}

impl Model {
    /// `pgcasbin._role_node_{name}__{gtype}`, the lockable nodes of one role definition.
    #[inline]
    pub fn node_table(&self, gtype: Key<'g'>) -> String {
        format!("{}._role_node_{}__{gtype}", crate::EXTSCHEMA, self.name)
    }

    /// Creates the node table of role definition `gtype`.
    pub fn create_node_table_stmt(&self, gtype: Key<'g'>) -> String {
        let (dom_def, node_key) = if self.role(gtype).is_some_and(RoleDefinition::has_domain) {
            ("dom text NOT NULL,", "dom, member")
        } else {
            ("", "member")
        };
        format!(
            "CREATE TABLE {node_table} (
                {dom_def}
                member text NOT NULL,
                PRIMARY KEY ({node_key})
            )",
            node_table = self.node_table(gtype)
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
}
