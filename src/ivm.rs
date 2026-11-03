//! Incremental view maintenance of the tables derived from role links, which make enforce fast:
//! each role definition's transitive closure (pgcasbin.role_closure), and subject levels
//! (pgcasbin.subject_level) for subjectPriority models.
//!
//! A statement trigger on the rule tables reads the changed links from its transition tables and
//! recomputes only the closure rows those changes can affect, at a cost that follows the rows
//! recomputed rather than the size of the model. Concurrent updates lock the nodes they touch
//! (rows of pgcasbin.role_node), so only overlapping ones wait for each other.

use crate::EXTSCHEMA;
use crate::Error;
use crate::model::{Effect, Model, RoleDefinition};
use crate::pg::Quote;
use pgrx::prelude::*;
use pgrx::spi::SpiClient;

/// Keeps role closures and subject levels current after a statement on rule tables. Changes are
/// read from the transition tables; TRUNCATE has none and rebuilds the model (the trigger's
/// argument) or, on pgcasbin.rule itself, every model.
#[pg_trigger]
fn rule_changed<'a>(
    trigger: &'a PgTrigger<'a>,
) -> Result<Option<PgHeapTuple<'a, AllocatedByPostgres>>, Error> {
    let args = trigger.extra_args()?;
    let tables: Vec<&str> = [
        trigger.new_transition_table_name()?,
        trigger.old_transition_table_name()?,
    ]
    .into_iter()
    .flatten()
    .collect();
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), Error> {
        if tables.is_empty() {
            let models = if args.is_empty() {
                client
                    .select(&format!("SELECT name FROM {EXTSCHEMA}.model"), None, &[])?
                    .map(|row| row.get::<String>(1).map(Option::unwrap_or_default))
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                args
            };
            for model in &models {
                refresh(client, model, None)?;
            }
            return Ok(());
        }
        unsafe {
            pg_sys::SPI_register_trigger_data(
                trigger.trigger_data() as *const pg_sys::TriggerData as *mut pg_sys::TriggerData
            );
        }
        let changed_types = tables
            .iter()
            .map(|t| format!("SELECT model, ptype FROM {t}"))
            .collect::<Vec<_>>()
            .join(" UNION ");
        let changes = client
            .select(
                format!("{changed_types} ORDER BY model, ptype").as_str(),
                None,
                &[],
            )?
            .map(|row| {
                Ok((
                    row.get::<String>(1)?.unwrap_or_default(),
                    row.get::<String>(2)?.unwrap_or_default(),
                ))
            })
            .collect::<Result<Vec<_>, pgrx::spi::Error>>()?;
        for model_changes in changes.chunk_by(|a, b| a.0 == b.0) {
            let ptypes: Vec<String> = model_changes
                .iter()
                .map(|(_, ptype)| ptype.clone())
                .collect();
            refresh(client, &model_changes[0].0, Some((&ptypes, &tables)))?;
        }
        Ok(())
    })?;
    Ok(None)
}

/// Brings `model`'s role closures and subject levels up to date and notifies listeners.
/// `changed` holds the rule types a statement changed and its transition tables; only the closure
/// rows those changes can affect are recomputed. None rebuilds everything.
pub(crate) fn refresh(
    client: &mut SpiClient,
    model: &str,
    changed: Option<(&[String], &[&str])>,
) -> Result<(), Error> {
    let Some(c) = Model::new_from_cached(model)? else {
        return Ok(());
    };
    let mut g_changed = false;
    for gtype in c
        .role_types()
        .map(|(gtype, _)| gtype)
        .filter(|gtype| changed.is_none_or(|(ptypes, _)| ptypes.contains(gtype)))
        .inspect(|gtype| {
            g_changed |= gtype == "g";
        })
    {
        lock_closure(client, &c, &gtype, changed.map(|(_, tables)| tables))?;
        match changed {
            None => {
                for sql in c.closure_rebuild_sql_iter(&gtype) {
                    client.update(sql.as_str(), None, &[])?;
                }
            }
            Some((_, tables)) => {
                client.update(c.closure_update_sql(&gtype, tables).as_str(), None, &[])?;
            }
        }
    }
    if g_changed && c.effect == Effect::SubjectPriority {
        for sql in c.subject_levels_sql_iter() {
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

/// Closure updates touching more nodes than this lock the whole role definition instead.
const NODE_LOCK_LIMIT: i64 = 10_000;

/// Locks, until commit, what the closure update of role definition `gtype` for a statement's
/// transition `tables` reads and writes, so that concurrent updates touching the same nodes run
/// one after the other and the later one sees the earlier one's links. Rebuilds (no tables), large
/// updates and g of a subjectPriority model, whose subject levels read all of g, lock the closure
/// table in SHARE ROW EXCLUSIVE mode. Other updates lock it in ROW EXCLUSIVE mode, which only
/// those exclude, and their nodes' `role_node` rows: FOR UPDATE where they rewrite closure rows,
/// FOR KEY SHARE where they reuse them. Nodes are listed and locked again until their set stops
/// changing, as waiting for a lock may have let another update change it. Under REPEATABLE READ and
/// SERIALIZABLE the snapshot cannot see what was waited for, so a busy lock is a serialization
/// failure instead.
fn lock_closure(
    client: &mut SpiClient,
    c: &Model,
    gtype: &str,
    tables: Option<&[&str]>,
) -> Result<(), Error> {
    let fixed_snapshot = unsafe { pg_sys::XactIsoLevel } >= pg_sys::XACT_REPEATABLE_READ as i32;
    let conflict = || -> ! {
        crate::pg::raise_serialization_failure(Error::ConcurrentRoleChange(c.name.clone()))
    };
    let closure = client
        .select(
            "SELECT $1::pg_catalog.regclass::pg_catalog.oid",
            Some(1),
            &[c.closure_leaf_name(gtype).as_str().into()],
        )?
        .first()
        .get_one::<pg_sys::Oid>()?
        .expect("the closure table exists");
    let lock_table = |mode: u32| unsafe {
        let mode = mode as pg_sys::LOCKMODE;
        if fixed_snapshot {
            if !pg_sys::ConditionalLockRelationOid(closure, mode) {
                conflict();
            }
        } else {
            pg_sys::LockRelationOid(closure, mode);
        }
    };
    let whole_table = || lock_table(pg_sys::ShareRowExclusiveLock);
    let Some(tables) = tables else {
        whole_table();
        return Ok(());
    };
    if gtype == "g" && c.effect == Effect::SubjectPriority {
        whole_table();
        return Ok(());
    }
    // A round lists the nodes and, if there are at most `limit`, locks them; it returns their
    // count and a digest of their set. Planned once, as it runs at least twice.
    let lock_sql = c.lock_nodes_sql(gtype, tables, fixed_snapshot);
    let round = client.prepare_mut(lock_sql.as_str(), &[PgOid::from(pg_sys::INT8OID)])?;
    let mut lock_round = |limit: i64| -> Result<(i64, Option<String>), Error> {
        let row = client.update(&round, Some(1), &[limit.into()])?;
        let (nodes, digest, locked) = row.first().get_three::<i64, String, i64>()?;
        let nodes = nodes.unwrap_or_default();
        if fixed_snapshot && nodes <= limit && locked.unwrap_or_default() < nodes {
            conflict();
        }
        Ok((nodes, digest))
    };
    // Above the limit the first round locks nothing, so that a large update takes the table lock
    // without holding a weaker one it would have to upgrade.
    let (nodes, mut digest) = lock_round(NODE_LOCK_LIMIT)?;
    if nodes > NODE_LOCK_LIMIT {
        whole_table();
        return Ok(());
    }
    lock_table(pg_sys::RowExclusiveLock);
    // Done once a round that locks nothing lists the nodes already locked.
    loop {
        let (_, now) = lock_round(-1)?;
        if now == digest {
            return Ok(());
        }
        digest = lock_round(i64::MAX)?.1;
    }
}

impl Model {
    /// Creates the model's partitions of the materialized tables, per role definition: its closure
    /// (pgcasbin.role_closure) and, with `nodes`, its lockable nodes (pgcasbin.role_node). Existing
    /// ones are kept, so that refresh_model also adds those an older pg_casbin did not create.
    pub fn create_materialized_table_sql_iter(&self, nodes: bool) -> impl Iterator<Item = String> {
        gen move {
            let model = self.name.quoted();
            for (table, parent, leaf_name) in [
                (
                    self.closure_table_name(),
                    "role_closure",
                    Self::closure_leaf_name as fn(&Self, &str) -> String,
                ),
                (self.node_table_name(), "role_node", Self::node_leaf_name),
            ]
            .into_iter()
            .take(if nodes { 2 } else { 1 })
            {
                yield format!(
                    "CREATE TABLE IF NOT EXISTS {table}
                    PARTITION OF {EXTSCHEMA}.{parent} FOR VALUES IN ({model})
                    PARTITION BY LIST (gtype)"
                );
                for (gtype, _) in self.role_types() {
                    let leaf = leaf_name(self, &gtype);
                    let gtype = gtype.quoted();
                    yield format!(
                        "CREATE TABLE IF NOT EXISTS {leaf}
                        PARTITION OF {table} FOR VALUES IN ({gtype})"
                    );
                }
            }
        }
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
    fn closure_update_sql(&self, gtype: &str, transition_tables: &[&str]) -> String {
        let closure_leaf = self.closure_leaf_name(gtype);
        let model = self.name.quoted();
        let quoted_gtype = gtype.quoted();
        let max_depth = self.max_hierarchy_level;
        let affected = self.affected_sql(gtype, transition_tables);
        let paths = self.closure_paths_sql(gtype, Some("SELECT member FROM affected"));
        let (closure_matches, closure_dom) = self.path_step_sql(gtype, "c.dom");
        // `stale` deletes and the INSERT upserts disjoint rows, so their order does not matter.
        format!(
            "WITH RECURSIVE {affected}, {paths}, fresh AS (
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

    /// The `changed` and `affected` CTEs of a closure update: the members of the links a statement
    /// changed, and those members with every member that reaches one of them.
    fn affected_sql(&self, gtype: &str, transition_tables: &[&str]) -> String {
        let closure_leaf = self.closure_leaf_name(gtype);
        let (model, quoted_gtype) = (self.name.quoted(), gtype.quoted());
        let changed = transition_tables
            .iter()
            .map(|table| {
                format!("SELECT v0 FROM {table} WHERE model = {model} AND ptype = {quoted_gtype}")
            })
            .collect::<Vec<_>>()
            .join(" UNION ");
        format!(
            "changed(member) AS (
                {changed}
            ), affected(member) AS (
                SELECT member FROM changed
                UNION
                SELECT c.member FROM changed, LATERAL (
                    SELECT member FROM {closure_leaf} c WHERE c.role = changed.member OFFSET 0
                ) c
            )"
        )
    }

    /// One round of node locking for a closure update. The nodes it touches are its affected
    /// members, whose closure rows it rewrites, and the members their links lead to outside them,
    /// whose closure rows it reuses; two updates can interfere only if one rewrites a node the other
    /// touches. With at most $1 nodes, adds their missing `role_node` rows, which other updates wait
    /// for until commit like for a lock, and locks the others in member order: FOR UPDATE if
    /// rewritten, else FOR KEY SHARE; with `skip_locked`, a row another transaction holds is skipped
    /// rather than waited for. Returns the node count, a digest of the node set and the rows locked
    /// or added.
    fn lock_nodes_sql(&self, gtype: &str, transition_tables: &[&str], skip_locked: bool) -> String {
        let role_leaf = self.rule_leaf_name(gtype);
        let (model, quoted_gtype) = (self.name.quoted(), gtype.quoted());
        let affected = self.affected_sql(gtype, transition_tables);
        let node_leaf = self.node_leaf_name(gtype);
        let wait = if skip_locked { " SKIP LOCKED" } else { "" };
        let locked = |rewritten: &str, strength: &str| {
            format!(
                "SELECT 1 FROM {node_leaf}
                WHERE model = {model} AND gtype = {quoted_gtype} AND (SELECT small FROM size)
                AND member = ANY (ARRAY(SELECT member FROM nodes WHERE rewritten = {rewritten}))
                ORDER BY member FOR {strength}{wait}"
            )
        };
        let (rewrite, reuse) = (locked("true", "UPDATE"), locked("false", "KEY SHARE"));
        format!(
            "WITH {affected}, nodes(member, rewritten) AS MATERIALIZED (
                SELECT member, true FROM affected
                UNION
                SELECT l.v1, false FROM affected, LATERAL (
                    SELECT v1 FROM {role_leaf} l
                    WHERE l.model = {model} AND l.ptype = {quoted_gtype} AND l.v0 = affected.member
                    AND l.v0 <> l.v1 OFFSET 0
                ) l
                WHERE (l.v1 IN (SELECT member FROM affected)) IS NOT TRUE
            ), size AS (
                SELECT count(*) AS nodes, count(*) <= $1 AS small FROM nodes
            ), added AS (
                INSERT INTO {node_leaf} (model, gtype, member)
                SELECT {model}, {quoted_gtype}, member FROM nodes WHERE (SELECT small FROM size)
                ORDER BY member
                ON CONFLICT DO NOTHING
                RETURNING 1
            ), rewrite AS (
                {rewrite}
            ), reuse AS (
                {reuse}
            )
            SELECT (SELECT nodes FROM size),
                (SELECT pg_catalog.md5(pg_catalog.string_agg(member || ':' || rewritten, ',' ORDER BY member)) FROM nodes),
                (SELECT count(*) FROM added) + (SELECT count(*) FROM rewrite) + (SELECT count(*) FROM reuse)"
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
    fn subject_levels_sql_iter(&self) -> impl Iterator<Item = String> {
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
}
