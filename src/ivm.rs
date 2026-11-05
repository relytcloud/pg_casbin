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
use itertools::Itertools;
use pgrx::prelude::*;
use pgrx::spi::{OwnedPreparedStatement, SpiClient};
use std::rc::Rc;

/// Keeps role closures and subject levels current after a statement on rule tables. Changes are
/// read from the transition tables; TRUNCATE has none and rebuilds the model (the trigger's
/// argument) or, on pgcasbin.rule itself, every model.
// Named with a leading underscore like pg_casbin's other internal functions; pg_trigger has no
// name option.
#[pg_trigger(
    sql = "CREATE FUNCTION \"_rule_changed\"() RETURNS TRIGGER LANGUAGE c AS 'MODULE_PATHNAME', '@FUNCTION_NAME@';"
)]
fn rule_changed<'a>(
    trigger: &'a PgTrigger<'a>,
) -> Result<Option<PgHeapTuple<'a, AllocatedByPostgres>>, Error> {
    let args = trigger.extra_args()?;
    let new_rows = trigger.new_transition_table_name()?;
    let old_rows = trigger.old_transition_table_name()?;
    let tables: Vec<&str> = [new_rows, old_rows].into_iter().flatten().collect();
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
            let ptypes: Vec<&str> = model_changes
                .iter()
                .map(|(_, ptype)| ptype.as_str())
                .collect();
            let changes = Changes {
                ptypes: &ptypes,
                tables: &tables,
                new_rows,
                old_rows,
            };
            refresh(client, &model_changes[0].0, Some(changes))?;
        }
        Ok(())
    })?;
    Ok(None)
}

/// What a statement on rule tables changed: the rule types, its transition tables, and of those
/// the ones of new and of old rows.
#[derive(Clone, Copy)]
pub(crate) struct Changes<'a> {
    ptypes: &'a [&'a str],
    tables: &'a [&'a str],
    new_rows: Option<&'a str>,
    old_rows: Option<&'a str>,
}

/// Brings `model`'s role closures and subject levels up to date and notifies listeners. Only the
/// closure rows `changed` can affect are recomputed; None rebuilds everything.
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
        .filter(|gtype| changed.is_none_or(|c| c.ptypes.contains(&gtype.as_str())))
        .inspect(|gtype| {
            g_changed |= gtype == "g";
        })
    {
        let tables = changed.map(|c| c.tables);
        let rebuild = lock_closure(client, &c, &gtype, tables)?;
        match tables.filter(|_| !rebuild) {
            Some(tables) => {
                let update = c.ivm_plan(client, "update", &gtype, tables, &[], || {
                    c.closure_update_sql(&gtype, tables)
                })?;
                client.update(&*update, None, &[])?;
            }
            None => {
                for sql in c.closure_rebuild_sql_iter(&gtype) {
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
            let columns = c.reflexive_columns(&gtype);
            let changed_columns: Vec<_> = columns
                .iter()
                .filter(|(ptype, _)| changes.ptypes.contains(&ptype.as_str()))
                .collect();
            if changed_columns.is_empty() {
                continue;
            }
            let values = |table: &str| {
                changed_columns
                    .iter()
                    .map(|(ptype, j)| {
                        format!(
                            "SELECT v{j} FROM {table} WHERE model = {} AND ptype = {}",
                            c.name.quoted(),
                            ptype.quoted()
                        )
                    })
                    .join(" UNION ")
            };
            let kind = |what: &str| format!("{what} {}", changes.ptypes.join(","));
            if let Some(new_rows) = changes.new_rows {
                let insert =
                    c.ivm_plan(client, &kind("reflexive"), &gtype, &[new_rows], &[], || {
                        c.reflexive_insert_sql(&gtype, &values(new_rows))
                    })?;
                client.update(&*insert, None, &[])?;
            }
            // Under REPEATABLE READ and SERIALIZABLE the snapshot cannot see a rule committed while
            // waiting for the lock, so rows are left, which still hold.
            let fixed_snapshot =
                unsafe { pg_sys::XactIsoLevel } >= pg_sys::XACT_REPEATABLE_READ as i32;
            if let Some(old_rows) = changes.old_rows.filter(|_| !fixed_snapshot) {
                let [lock, delete] = c.reflexive_delete_sql(&gtype, &values(old_rows), &columns);
                for (what, sql) in [("reflexive lock", lock), ("reflexive delete", delete)] {
                    let plan = c.ivm_plan(client, &kind(what), &gtype, &[old_rows], &[], || sql)?;
                    client.update(&*plan, None, &[])?;
                }
            }
        }
    }
    if g_changed && c.effects.contains(&Effect::SubjectPriority) {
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
    gtype: &str,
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
            &[c.closure_leaf_name(gtype).as_str().into()],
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
        let changed = tables
            .iter()
            .map(|t| {
                format!(
                    "SELECT 1 FROM {t} WHERE model = {} AND ptype = {} AND v2 = {}",
                    c.name.quoted(),
                    gtype.quoted(),
                    wildcard.quoted()
                )
            })
            .join(" UNION ALL ");
        let wildcard_changed = client
            .select(&format!("SELECT EXISTS ({changed})"), Some(1), &[])?
            .first()
            .get_one::<bool>()?
            .unwrap_or_default();
        if wildcard_changed {
            lock_whole_table();
            return Ok(true);
        }
    }
    if gtype == "g" && c.effects.contains(&Effect::SubjectPriority) {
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
        || c.lock_nodes_sql(gtype, tables, fixed_snapshot),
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
    /// The statement `kind` of closure maintenance for role definition `gtype` and the transition
    /// `tables` a trigger registered, prepared from `sql` on first use and kept with the cached
    /// model, as planning these statements costs more than running them for small changes.
    /// Postgres plans them again after DDL on the tables they read.
    fn ivm_plan(
        &self,
        client: &SpiClient,
        kind: &str,
        gtype: &str,
        tables: &[&str],
        args: &[PgOid],
        sql: impl FnOnce() -> String,
    ) -> Result<Rc<OwnedPreparedStatement>, Error> {
        let key = format!("{kind} {gtype} {}", tables.join(" "));
        if let Some(plan) = self.ivm_plans.borrow().get(&key) {
            return Ok(plan.clone());
        }
        let plan = Rc::new(client.prepare_mut(sql().as_str(), args)?.keep());
        self.ivm_plans.borrow_mut().insert(key, plan.clone());
        Ok(plan)
    }

    /// Creates the model's partitions of the materialized tables, as (parent, table, statement): per role
    /// definition, its closure (pgcasbin.role_closure) and its lockable nodes (pgcasbin.role_node),
    /// and its subject levels (pgcasbin.subject_level). Existing ones are kept, so that
    /// refresh_model also adds those an older pg_casbin did not create.
    pub fn create_materialized_table_sql_iter(
        &self,
    ) -> impl Iterator<Item = (String, String, String)> {
        gen move {
            let model = self.name.quoted();
            for (table, parent, leaf_name) in [
                (
                    self.closure_table_name(),
                    "role_closure",
                    Self::closure_leaf_name as fn(&Self, &str) -> String,
                ),
                (self.node_table_name(), "role_node", Self::node_leaf_name),
            ] {
                yield (
                    format!("{EXTSCHEMA}.{parent}"),
                    table.clone(),
                    format!(
                        "CREATE TABLE IF NOT EXISTS {table}
                        PARTITION OF {EXTSCHEMA}.{parent} FOR VALUES IN ({model})
                        PARTITION BY LIST (gtype)"
                    ),
                );
                for (gtype, _) in self.role_types() {
                    let leaf = leaf_name(self, &gtype);
                    let gtype = gtype.quoted();
                    yield (
                        table.clone(),
                        leaf.clone(),
                        format!(
                            "CREATE TABLE IF NOT EXISTS {leaf}
                            PARTITION OF {table} FOR VALUES IN ({gtype})"
                        ),
                    );
                }
            }
            let subject_levels = self.subject_level_table_name();
            yield (
                format!("{EXTSCHEMA}.subject_level"),
                subject_levels.clone(),
                format!(
                    "CREATE TABLE IF NOT EXISTS {subject_levels}
                    PARTITION OF {EXTSCHEMA}.subject_level FOR VALUES IN ({model})"
                ),
            );
        }
    }

    /// Statements that recompute the whole closure of role definition `gtype`.
    pub fn closure_rebuild_sql_iter(&self, gtype: &str) -> impl Iterator<Item = String> {
        gen move {
            let closure_leaf = self.closure_leaf_name(gtype);
            let model = self.name.quoted();
            let quoted_gtype = gtype.quoted();
            let paths = self.closure_paths_sql(gtype);
            yield format!("DELETE FROM {closure_leaf}");
            yield format!(
                "INSERT INTO {closure_leaf} (model, gtype, dom, member, role, depth)
                WITH RECURSIVE {paths}
                SELECT {model}, {quoted_gtype}, dom, member, role, min(depth)
                FROM paths
                WHERE member <> role
                GROUP BY dom, member, role"
            );
            if let Some(values) = self.reflexive_values_sql(gtype) {
                yield self.reflexive_insert_sql(gtype, &values);
            }
        }
    }

    /// The values of role definition `gtype`'s reflexive columns in all rules, and '', the value
    /// of every field of the empty rule that checks read when there are no rules; None if it has
    /// no reflexive columns.
    pub fn reflexive_values_sql(&self, gtype: &str) -> Option<String> {
        let columns = self.reflexive_columns(gtype);
        (!columns.is_empty()).then(|| {
            std::iter::once("SELECT ''".to_owned())
                .chain(
                    columns.iter().map(|(ptype, j)| {
                        format!("SELECT v{j} FROM {}", self.rule_leaf_name(ptype))
                    }),
                )
                .join(" UNION ")
        })
    }

    /// Adds reflexive closure rows (member = role, depth 0) of role definition `gtype` for the
    /// values `values` selects: joined by a check, they let a request field equal to a rule field
    /// match it. They hold in every domain, so they are stored in domain ''. Existing ones are
    /// locked against a concurrent delete (see `reflexive_delete_sql`); all in value order, as the
    /// delete locks them.
    pub fn reflexive_insert_sql(&self, gtype: &str, values: &str) -> String {
        format!(
            "INSERT INTO {} (model, gtype, dom, member, role, depth)
            SELECT DISTINCT {}, {}, '', v, v, 0 FROM ({values}) reflexive(v) ORDER BY v
            ON CONFLICT (model, gtype, dom, member, role) DO UPDATE SET depth = 0 WHERE false",
            self.closure_leaf_name(gtype),
            self.name.quoted(),
            gtype.quoted()
        )
    }

    /// Statements that drop the reflexive rows of role definition `gtype` for the values `values`
    /// selects that no rule holds in a reflexive column (`columns`) any more: one locking the rows
    /// in value order, and one deleting them, which in READ COMMITTED sees the rules a concurrent
    /// insert committed while it waited for the lock. '' stays.
    pub fn reflexive_delete_sql(
        &self,
        gtype: &str,
        values: &str,
        columns: &[(String, usize)],
    ) -> [String; 2] {
        let closure_leaf = self.closure_leaf_name(gtype);
        let rows =
            format!("c.dom = '' AND c.depth = 0 AND c.member <> '' AND c.member IN ({values})");
        let held = columns
            .iter()
            .map(|(ptype, j)| {
                format!(
                    " AND NOT EXISTS (SELECT 1 FROM {} p WHERE p.v{j} = c.member)",
                    self.rule_leaf_name(ptype)
                )
            })
            .join("");
        [
            format!("SELECT 1 FROM {closure_leaf} c WHERE {rows} ORDER BY c.member FOR UPDATE"),
            format!("DELETE FROM {closure_leaf} c WHERE {rows}{held}"),
        ]
    }

    /// Updates the closure of role definition `gtype` after a statement changed links of concrete
    /// domains (not a wildcard one), given its transition tables. Only the closure rows of the
    /// changed links' domains, and in each of the changed members and every member reaching one of
    /// them, can change. Their paths are walked along their own links of that domain (or the
    /// wildcard one) until they leave that set, and continue with the unchanged closure rows of the
    /// member they leave it at, so the cost follows the rows recomputed, not the size of the model.
    /// A path takes the domain of its first concrete link, so paths of wildcard links only stay
    /// wildcard rows, which do not change; `target` is the domain whose rows a path is for.
    fn closure_update_sql(&self, gtype: &str, transition_tables: &[&str]) -> String {
        let role_leaf = self.rule_leaf_name(gtype);
        let closure_leaf = self.closure_leaf_name(gtype);
        let model = self.name.quoted();
        let quoted_gtype = gtype.quoted();
        let max_depth = self.max_hierarchy_level;
        let affected = self.affected_sql(gtype, transition_tables);
        let wildcard = self.wildcard(gtype).map(Quote::quoted);
        // Domains a path for `target` may step through, and its domain after a step into `next`.
        let dom_within = |target: &str| match &wildcard {
            Some(w) => format!("IN ({target}, {w})"),
            None => format!("= {target}"),
        };
        let next_dom = |path: &str, next: &str| match &wildcard {
            Some(w) => format!("CASE WHEN {path} = {w} THEN {next} ELSE {path} END"),
            None => path.to_owned(),
        };
        let links_of = |member: &str, target: &str| {
            format!(
                "LATERAL (
                    SELECT v1, v2 FROM {role_leaf} l
                    WHERE l.v0 = {member} AND l.v0 <> l.v1 AND l.v2 {} OFFSET 0
                ) links",
                dom_within(target)
            )
        };
        let (start_links, walk_links) = (
            links_of("start.member", "start.dom"),
            links_of("paths.role", "paths.target"),
        );
        let (start_dom, walk_dom, jump_dom) = (
            next_dom("links.v2", "links.v2"),
            next_dom("paths.dom", "links.v2"),
            next_dom("paths.dom", "c.dom"),
        );
        let reused = dom_within("paths.target");
        // Not top-level IN, which the planner would turn into joins on estimates that are poor for
        // transition tables; these stay hashed subplans.
        let in_affected = "((paths.role, paths.target) IN (SELECT member, dom FROM affected))";
        // `stale` deletes and the INSERT upserts disjoint rows, so their order does not matter. It
        // deletes the rows it found by ctid, which no join estimate can turn into a scan.
        format!(
            "WITH RECURSIVE {affected}, paths(member, role, target, dom, depth) AS (
                SELECT start.member, links.v1, start.dom, {start_dom}, 1
                FROM affected start, {start_links}
                UNION
                SELECT paths.member, links.v1, paths.target, {walk_dom}, paths.depth + 1
                FROM paths, {walk_links}
                WHERE paths.depth < {max_depth} AND {in_affected} IS TRUE
            ), fresh AS (
                SELECT dom, member, role, min(depth) AS depth
                FROM (
                    SELECT target, dom, member, role, depth FROM paths
                    UNION ALL
                    SELECT paths.target, {jump_dom}, paths.member, c.role, paths.depth + c.depth
                    FROM paths, LATERAL (
                        SELECT role, dom, depth FROM {closure_leaf} c
                        WHERE c.member = paths.role AND c.dom {reused} OFFSET 0
                    ) c
                    WHERE {in_affected} IS NOT TRUE AND paths.depth + c.depth <= {max_depth}
                ) all_paths
                WHERE dom = target AND member <> role
                GROUP BY dom, member, role
            ), stale AS (
                DELETE FROM {closure_leaf}
                WHERE ctid = ANY (ARRAY(
                    SELECT c.ctid FROM affected, LATERAL (
                        SELECT ctid, role FROM {closure_leaf} c
                        WHERE c.member = affected.member AND c.dom = affected.dom AND c.depth > 0
                        OFFSET 0
                    ) c
                    WHERE (affected.dom, affected.member, c.role) NOT IN (SELECT dom, member, role FROM fresh)
                ))
            )
            INSERT INTO {closure_leaf} AS closure (model, gtype, dom, member, role, depth)
            SELECT {model}, {quoted_gtype}, dom, member, role, depth FROM fresh
            ON CONFLICT (model, gtype, dom, member, role) DO UPDATE SET depth = EXCLUDED.depth
            WHERE closure.depth <> EXCLUDED.depth"
        )
    }

    /// The `changed` and `affected` CTEs of a closure update, as (member, dom): the members of the
    /// links a statement changed in their links' domains ('' without one), and in each domain those
    /// members with every member that reaches one of them there or through wildcard links.
    fn affected_sql(&self, gtype: &str, transition_tables: &[&str]) -> String {
        let closure_leaf = self.closure_leaf_name(gtype);
        let reaching = match self.wildcard(gtype) {
            Some(w) => format!("IN (changed.dom, {})", w.quoted()),
            None => "= changed.dom".to_owned(),
        };
        let (model, quoted_gtype) = (self.name.quoted(), gtype.quoted());
        let changed = transition_tables
            .iter()
            .map(|table| {
                format!(
                    "SELECT v0, v2 FROM {table} WHERE model = {model} AND ptype = {quoted_gtype}"
                )
            })
            .join(" UNION ");
        format!(
            "changed(member, dom) AS (
                {changed}
            ), affected(member, dom) AS (
                SELECT member, dom FROM changed
                UNION
                SELECT c.member, changed.dom FROM changed, LATERAL (
                    SELECT member FROM {closure_leaf} c
                    WHERE c.role = changed.member AND c.dom {reaching} OFFSET 0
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
    fn lock_nodes_sql(&self, gtype: &str, transition_tables: &[&str], skip_locked: bool) -> String {
        let role_leaf = self.rule_leaf_name(gtype);
        let (model, quoted_gtype) = (self.name.quoted(), gtype.quoted());
        let affected = self.affected_sql(gtype, transition_tables);
        let node_leaf = self.node_leaf_name(gtype);
        let wait = if skip_locked { " SKIP LOCKED" } else { "" };
        let within = match self.wildcard(gtype) {
            Some(w) => format!("IN (affected.dom, {})", w.quoted()),
            None => "= affected.dom".to_owned(),
        };
        let lock_nodes = |rewritten: &str, strength: &str| {
            format!(
                "SELECT 1 FROM {node_leaf}
                WHERE model = {model} AND gtype = {quoted_gtype} AND (SELECT small FROM size)
                AND (dom, member) IN (SELECT dom, member FROM nodes WHERE rewritten = {rewritten})
                ORDER BY dom, member FOR {strength}{wait}"
            )
        };
        let (rewrite, reuse) = (
            lock_nodes("true", "UPDATE"),
            lock_nodes("false", "KEY SHARE"),
        );
        format!(
            "WITH {affected}, nodes(dom, member, rewritten) AS MATERIALIZED (
                SELECT dom, member, true FROM affected
                UNION
                SELECT affected.dom, l.v1, false FROM affected, LATERAL (
                    SELECT v1 FROM {role_leaf} l
                    WHERE l.v0 = affected.member AND l.v0 <> l.v1 AND l.v2 {within} OFFSET 0
                ) l
                WHERE ((affected.dom, l.v1) IN (SELECT dom, member FROM affected)) IS NOT TRUE
            ), size AS (
                SELECT count(*) AS nodes, count(*) <= $1 AS small FROM nodes
            ), added AS (
                INSERT INTO {node_leaf} (model, gtype, dom, member)
                SELECT {model}, {quoted_gtype}, dom, member FROM nodes WHERE (SELECT small FROM size)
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

    /// The `paths` CTE of role definition `gtype`: paths along all its links up to the hierarchy
    /// limit. Each step looks its links up per member in a LATERAL subquery the planner cannot
    /// flatten, so the walk costs an index probe per path, also when statistics are stale, as on a
    /// model loaded in the same transaction.
    fn closure_paths_sql(&self, gtype: &str) -> String {
        let role_leaf = self.rule_leaf_name(gtype);
        let max_depth = self.max_hierarchy_level;
        let (link_matches, next_dom) = self.path_step_sql(gtype, "links.v2");
        // By v0 alone: conditions on the leaf's constant model and ptype look selective without
        // statistics and would let the planner scan its primary key instead of the v0 index.
        format!(
            "paths(member, role, dom, depth) AS (
                SELECT links.v0, links.v1, links.v2, 1
                FROM {role_leaf} links WHERE links.v0 <> links.v1
                UNION
                SELECT paths.member, links.v1, {next_dom}, paths.depth + 1
                FROM paths, LATERAL (
                    SELECT v1, v2 FROM {role_leaf} l
                    WHERE l.v0 = paths.role AND l.v0 <> l.v1 OFFSET 0
                ) links
                WHERE paths.depth < {max_depth} AND {link_matches}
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
                SELECT {model}, nodes.dom, nodes.name, coalesce(levels.level, 1)
                FROM nodes LEFT JOIN (
                    SELECT dom, name, max(level) AS level FROM walk GROUP BY dom, name
                ) levels USING (dom, name)"
            );
        }
    }
}
