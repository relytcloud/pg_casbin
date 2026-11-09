//! Tables derived from role links, which make enforce fast, and their incremental maintenance:
//! each role definition's transitive closure (`closure`), or with `deep`, its materialized paths
//! (`paths`), and subject levels (`levels`) for subjectPriority models.
//!
//! A statement trigger on the rule tables reads the changed links from its transition tables and
//! recomputes only the rows those changes can affect, at a cost that follows the rows recomputed
//! rather than the size of the model. Concurrent updates lock the nodes they touch (`lock`), so
//! only overlapping ones wait for each other.

mod closure;
mod levels;
mod lock;
mod paths;

use crate::EXTSCHEMA;
use crate::Error;
use crate::model::{Effect, Key, Model, PType};
use itertools::{Either, Itertools};
use lock::IvmMode;
use pgrx::prelude::*;
use pgrx::spi::{OwnedPreparedStatement, SpiClient};
use pgrx::{GucContext, GucFlags, GucRegistry, GucSetting};
use std::cell::Cell;
use std::rc::Rc;

/// The tables derived from a model's role links, named `{prefix}_{model}__{gtype}`, or
/// `{prefix}_{model}` for subject levels.
#[derive(Clone, Copy)]
pub enum DerivedTable {
    Closure,
    Node,
    Path,
    SubjectLevel,
}

impl DerivedTable {
    /// The ones kept per role definition.
    pub const PER_ROLE_DEFINITION: [Self; 3] = [Self::Closure, Self::Node, Self::Path];

    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Closure => "_role_closure",
            Self::Node => "_role_node",
            Self::Path => "_role_path",
            Self::SubjectLevel => "_subject_level",
        }
    }
}

impl Model {
    /// `pgcasbin.{prefix}_{name}__{gtype}`, derived table `table` of role definition `gtype`.
    fn derived_table(&self, table: DerivedTable, gtype: Key<'g'>) -> String {
        format!(
            "{EXTSCHEMA}.{prefix}_{name}__{gtype}",
            prefix = table.prefix(),
            name = self.name
        )
    }
}

/// `pgcasbin.cache_ivm_plans`: whether maintenance statements are prepared once per session.
static CACHE_IVM_PLANS: GucSetting<bool> = GucSetting::<bool>::new(false);

pub fn register_gucs() {
    GucRegistry::define_bool_guc(
        c"pgcasbin.cache_ivm_plans",
        c"Keeps the statements that maintain role closures prepared in each session.",
        c"Saves planning them on every change of role links or rules, which is most of the cost of small changes; off plans them for the tables' current sizes every time.",
        &CACHE_IVM_PLANS,
        GucContext::Userset,
        GucFlags::default(),
    );
}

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
    let trigger_data = trigger.trigger_data() as *const pg_sys::TriggerData;
    let count = |rows: *mut pg_sys::Tuplestorestate| {
        if rows.is_null() {
            0
        } else {
            unsafe { pg_sys::tuplestore_tuple_count(rows) }
        }
    };
    let (new_count, old_count) = unsafe {
        (
            count((*trigger_data).tg_newtable),
            count((*trigger_data).tg_oldtable),
        )
    };
    let truncated = Changes {
        ptype,
        tables: &[],
        new_rows: None,
        old_rows: None,
        new_count: 0,
        old_count: 0,
    };
    if !tables.is_empty() && new_count + old_count == 0 {
        return Ok(None);
    }
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), Error> {
        if tables.is_empty() {
            return refresh(client, model, Some(truncated));
        }
        unsafe {
            pg_sys::SPI_register_trigger_data(trigger_data as *mut pg_sys::TriggerData);
        }
        if let [new_rows, old_rows] = tables[..] {
            let changed = c.transition_plan(client, IvmStmt::Changed, &tables, || {
                format!("SELECT EXISTS ({new_rows} UNION ALL {old_rows})")
            })?;
            let changed = client
                .select(&*changed, Some(1), &[])?
                .first()
                .get_one::<bool>()?
                .unwrap_or_default();
            if !changed {
                return Ok(());
            }
        }
        let changes = Changes {
            ptype,
            tables: &tables,
            new_rows: new_rows.as_deref(),
            old_rows: old_rows.as_deref(),
            new_count,
            old_count,
        };
        refresh(client, model, Some(changes))
    })?;
    Ok(None)
}

/// What a statement on rule tables changed: the rule type, its transition tables (none for
/// TRUNCATE), of those the ones of new and of old rows, and the counts of those rows, of an
/// UPDATE before its unchanged rows are dropped.
#[derive(Clone, Copy)]
pub(crate) struct Changes<'a> {
    ptype: PType,
    tables: &'a [&'a str],
    new_rows: Option<&'a str>,
    old_rows: Option<&'a str>,
    new_count: i64,
    old_count: i64,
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
    let gtypes = c
        .role_types()
        .map(|(gtype, _)| gtype)
        .filter(|&gtype| {
            changed.is_none_or(|ch| {
                // A truncated policy table leaves self rows of its values to drop.
                let truncated_values = ch.tables.is_empty()
                    && c.reflexive_columns(gtype)
                        .iter()
                        .any(|&(p, _)| PType::from(p) == ch.ptype);
                PType::from(gtype) == ch.ptype || truncated_values
            })
        })
        .collect_vec();
    for &gtype in &gtypes {
        let tables = changed.map(|c| c.tables).filter(|t| !t.is_empty());
        match lock::lock_update(client, &c, gtype, tables)? {
            IvmMode::Rebuild => {
                c.rebuild_stmt_iter(gtype)
                    .try_for_each(|stmt| client.update(&stmt, None, &[]).map(drop))?;
            }
            IvmMode::Update => {
                let changes = changed.expect("transition tables come with changes");
                if c.is_deep(gtype) {
                    paths::update(client, &c, gtype, changes)?;
                } else {
                    closure::update(client, &c, gtype, changes)?;
                }
            }
        }
    }
    // Reflexive rows follow the values of the rules' reflexive columns. Both writes lock the rows
    // they touch, and the delete looks for rules still holding a value in a later statement than
    // its lock, so a concurrent rule with the same value keeps its row or adds it again.
    if let Some(changes) = changed {
        for (gtype, _) in c.role_types() {
            let changed_columns = c
                .reflexive_columns(gtype)
                .iter()
                .filter(|&&(p, _)| PType::from(p) == changes.ptype)
                .collect_vec();
            if changed_columns.is_empty() {
                continue;
            }
            let values_query = |table: &str| {
                changed_columns
                    .iter()
                    .map(|&&(p, j)| {
                        format!(
                            "SELECT {column} FROM {table}",
                            column = c.field_columns(p)[j]
                        )
                    })
                    .join(" UNION ")
            };
            let ptype = changes.ptype;
            if let Some(new_rows) = changes.new_rows {
                let insert = c.ivm_plan(
                    client,
                    IvmStmt::ReflexiveInsert(ptype),
                    gtype,
                    &[new_rows],
                    &[],
                    || c.reflexive_insert_stmt(gtype, &values_query(new_rows)),
                )?;
                client.update(&*insert, None, &[])?;
            }
            // Under REPEATABLE READ and SERIALIZABLE the snapshot cannot see a rule committed while
            // waiting for the lock, so rows are left, which still hold.
            let fixed_snapshot = crate::pg::fixed_snapshot();
            if let Some(old_rows) = changes.old_rows.filter(|_| !fixed_snapshot) {
                let [lock, delete] = c.reflexive_delete_stmts(gtype, &values_query(old_rows));
                [
                    (IvmStmt::ReflexiveLock(ptype), lock),
                    (IvmStmt::ReflexiveDelete(ptype), delete),
                ]
                .into_iter()
                .try_for_each(|(stmt, sql)| {
                    let plan = c.ivm_plan(client, stmt, gtype, &[old_rows], &[], || sql)?;
                    client.update(&*plan, None, &[])?;
                    Ok::<_, Error>(())
                })?;
            }
        }
    }
    if gtypes.contains(&Key::default()) && c.effects.contains(&Effect::SubjectPriority) {
        client.update(&c.subject_levels_stmt(), None, &[])?;
    }
    unsafe {
        pgrx::direct_function_call_as_datum(
            pg_sys::pg_notify,
            &[NOTIFY_CHANNEL.into_datum(), model.into_datum()],
        );
    }
    Ok(())
}

/// The channel notified after a model's rules change, with the model's name as payload.
const NOTIFY_CHANNEL: &str = "casbin_policy";

/// The closure maintenance statements, keys of their prepared plans.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum IvmStmt {
    Changed,
    Wildcard,
    Lock,
    LockSkipLocked,
    Update,
    TreeDelete,
    TreeInsert,
    NewRoles,
    OldRoles,
    OldRolesLock,
    OldRolesSelf,
    Paths,
    ReflexiveInsert(PType),
    ReflexiveLock(PType),
    ReflexiveDelete(PType),
}

/// What an `IvmPlan` is kept by: the statement, its role definition, and its transition tables.
pub(crate) type IvmPlanKey = (IvmStmt, Option<Key<'g'>>, String);

/// A prepared closure maintenance statement and the pages of the tables it reads when prepared.
pub(crate) struct IvmPlan {
    statement: Rc<OwnedPreparedStatement>,
    pages: Vec<(pg_sys::Oid, pg_sys::BlockNumber)>,
    uses: Cell<u32>,
}

impl IvmPlan {
    /// Whether a table it reads has more than doubled, checked on its 1st, 2nd, 4th, 8th... use,
    /// as each check reads the sizes from the file system: tables growing fast are caught early,
    /// and a plan used long rarely checks.
    fn outgrown(&self) -> bool {
        let uses = self.uses.get() + 1;
        self.uses.set(uses);
        uses.is_power_of_two()
            && self
                .pages
                .iter()
                .any(|&(oid, pages)| relation_pages(oid) > 2 * pages.max(UNANALYZED_PAGES))
    }
}

/// The pages the planner takes a table never analyzed for at least.
const UNANALYZED_PAGES: pg_sys::BlockNumber = 10;

/// The pages of relation `oid` now.
fn relation_pages(oid: pg_sys::Oid) -> pg_sys::BlockNumber {
    unsafe {
        let rel = pg_sys::relation_open(oid, pg_sys::AccessShareLock as pg_sys::LOCKMODE);
        let pages = pg_sys::RelationGetNumberOfBlocksInFork(rel, pg_sys::ForkNumber::MAIN_FORKNUM);
        pg_sys::relation_close(rel, pg_sys::NoLock as pg_sys::LOCKMODE);
        pages
    }
}

impl Model {
    /// Statement `stmt` of closure maintenance for role definition `gtype` and the transition
    /// `tables` a trigger registered, prepared from `sql`. With `pgcasbin.cache_ivm_plans` it is
    /// kept with the cached model, as planning costs more than running it for small changes, and
    /// prepared again once a table it reads outgrows the plan.
    fn ivm_plan(
        &self,
        client: &SpiClient,
        stmt: IvmStmt,
        gtype: Key<'g'>,
        tables: &[&str],
        args: &[PgOid],
        sql: impl FnOnce() -> String,
    ) -> Result<Rc<OwnedPreparedStatement>, Error> {
        let key = (stmt, Some(gtype), tables.join(" "));
        self.cached_plan(client, key, || self.ivm_tables(gtype), args, sql)
    }

    /// Statement `stmt` reading only the transition `tables` a trigger registered, prepared from
    /// `sql`, like `ivm_plan`.
    fn transition_plan(
        &self,
        client: &SpiClient,
        stmt: IvmStmt,
        tables: &[&str],
        sql: impl FnOnce() -> String,
    ) -> Result<Rc<OwnedPreparedStatement>, Error> {
        let key = (stmt, None, tables.join(" "));
        self.cached_plan(client, key, Vec::new, &[], sql)
    }

    /// The statement `key` in `ivm_plans`, prepared from `sql` unless kept and not outgrown, with
    /// the sizes of the `read` tables; prepared every time unless `pgcasbin.cache_ivm_plans`.
    fn cached_plan(
        &self,
        client: &SpiClient,
        key: IvmPlanKey,
        read: impl FnOnce() -> Vec<String>,
        args: &[PgOid],
        sql: impl FnOnce() -> String,
    ) -> Result<Rc<OwnedPreparedStatement>, Error> {
        if !CACHE_IVM_PLANS.get() {
            return Ok(Rc::new(client.prepare_mut(sql().as_str(), args)?.keep()));
        }
        if let Some(plan) = self.ivm_plans.borrow().get(&key)
            && !plan.outgrown()
        {
            return Ok(plan.statement.clone());
        }
        let pages = read()
            .iter()
            .map(|table| {
                let oid = crate::pg::relation_oid(table);
                (oid, relation_pages(oid))
            })
            .collect();
        let statement = Rc::new(client.prepare_mut(sql().as_str(), args)?.keep());
        self.ivm_plans.borrow_mut().insert(
            key,
            IvmPlan {
                statement: statement.clone(),
                pages,
                uses: Cell::new(0),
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
                .iter()
                .map(|&(p, _)| self.rule_table(p))
                .unique(),
        )
        .collect()
    }

    /// Creates the model's materialized tables, as (table, statement): per role definition, its
    /// closure, its lockable nodes and the paths of a deep tree, and the subject levels of a
    /// subjectPriority model.
    pub fn create_materialized_table_stmt_iter(&self) -> impl Iterator<Item = (String, String)> {
        gen move {
            for (gtype, _) in self.role_types() {
                yield (
                    self.closure_table(gtype),
                    self.create_closure_table_stmt(gtype),
                );
                yield (self.node_table(gtype), self.create_node_table_stmt(gtype));
                if self.is_deep(gtype) {
                    yield (self.path_table(gtype), self.create_path_table_stmt(gtype));
                }
            }
            if self.effects.contains(&Effect::SubjectPriority) {
                yield (
                    self.subject_level_table(),
                    self.create_subject_level_table_stmt(),
                );
            }
        }
    }

    /// Statements that recompute what role definition `gtype`'s links derive: its closure, or with
    /// `deep`, its paths, which a deep tree keeps in place of closure rows.
    pub fn rebuild_stmt_iter(&self, gtype: Key<'g'>) -> impl Iterator<Item = String> {
        if self.is_deep(gtype) {
            Either::Left(self.path_rebuild_stmt_iter(gtype))
        } else {
            Either::Right(self.closure_rebuild_stmt_iter(gtype))
        }
    }

    /// The values role definition `gtype` keeps depth-0 closure rows for: those of
    /// `reflexive_values_query`, and if it is leafy, every role, which its members reach the
    /// closure rows of through their anchors (see `Model::anchor_subquery`).
    pub fn self_values_query(&self, gtype: Key<'g'>) -> Option<String> {
        let reflexive = self.reflexive_values_query(gtype);
        if !self.is_leafy(gtype) {
            return reflexive;
        }
        Some(format!(
            "{reflexive} UNION SELECT role FROM {links}",
            reflexive = reflexive.as_deref().unwrap_or("SELECT ''"),
            links = self.rule_table(gtype)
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

    /// Adds the self rows of role definition `gtype` for the values `values_query` selects, which
    /// let a request field equal to a rule field match it.
    pub fn reflexive_insert_stmt(&self, gtype: Key<'g'>, values_query: &str) -> String {
        if self.is_deep(gtype) {
            self.path_reflexive_insert_stmt(gtype, values_query)
        } else {
            self.closure_reflexive_insert_stmt(gtype, values_query)
        }
    }

    /// Statements that lock and then drop the self rows of role definition `gtype` for the values
    /// `values_query` selects that no rule holds any more.
    pub fn reflexive_delete_stmts(&self, gtype: Key<'g'>, values_query: &str) -> [String; 2] {
        if self.is_deep(gtype) {
            self.path_reflexive_delete_stmts(gtype, values_query)
        } else {
            self.closure_reflexive_delete_stmts(gtype, values_query)
        }
    }

    /// The anchors of leafy role definition `gtype`'s members, as a FROM item with columns member,
    /// anchor and, with a domain, dom: a member reaches what its anchors, its roles and itself if
    /// it has depth-0 rows, reach in the closure, which holds rows of roles only.
    pub fn anchor_subquery(&self, gtype: Key<'g'>) -> String {
        let (link_dom, self_dom) = if self.has_domain(gtype) {
            (", l.dom", ", s.dom")
        } else {
            ("", "")
        };
        let links = self.rule_table(gtype);
        // A deep tree's nodes reach their own paths.
        if self.is_deep(gtype) {
            return format!(
                "(SELECT l.member, l.role AS anchor{link_dom} FROM {links} l WHERE l.member <> l.role
                UNION ALL SELECT s.member, s.member{self_dom} FROM {paths} s)",
                paths = self.path_table(gtype)
            );
        }
        format!(
            "(SELECT l.member, l.role AS anchor{link_dom} FROM {links} l WHERE l.member <> l.role
            UNION ALL SELECT s.member, s.role{self_dom} FROM {closure} s WHERE s.depth = 0)",
            closure = self.closure_table(gtype)
        )
    }

    /// Whether member $1 reaches role $2 through role definition `gtype` in domain $3 or $4: by
    /// at least one link, so not by the closure's depth-0 rows alone.
    pub fn has_link_query(&self, gtype: Key<'g'>) -> String {
        if self.is_deep(gtype) {
            self.path_has_link_query(gtype)
        } else {
            self.closure_has_link_query(gtype)
        }
    }

    /// The `changed_links(member, role, dom)` CTE: the links a statement changed, from its
    /// transition tables, read once however many CTEs look at them.
    pub fn changed_links_cte(&self, gtype: Key<'g'>, transition_tables: &[&str]) -> String {
        let link_dom = self.dom_column(gtype, "t");
        let changed_links = transition_tables
            .iter()
            .map(|table| format!("SELECT t.member, t.role, {link_dom} FROM {table} t"))
            .join(" UNION ALL ");
        format!("changed_links(member, role, dom) AS ({changed_links})")
    }

    /// The rows of role definition `gtype` joining members to their roles, as `alias`, for a role
    /// call with the given member, role and domain arguments (as SQL), each condition left out
    /// where its argument is None.
    pub fn closure_rows(
        &self,
        gtype: Key<'g'>,
        alias: &str,
        member: Option<&str>,
        role: Option<&str>,
        dom: Option<&str>,
    ) -> ClosureRows {
        if self.is_deep(gtype) {
            self.path_rows(gtype, alias, member, role, dom)
        } else {
            self.closure_table_rows(gtype, alias, member, role, dom)
        }
    }
}

/// HasLink: member reaches role directly or through other roles (in domain dom).
///   select p.* from pgcasbin.rule_docs__p p where pgcasbin.has_link('alice', p.sub, model => 'docs');
#[pg_extern(stable)]
fn has_link(
    member: &str,
    role: &str,
    dom: default!(&str, "''"),
    gtype: default!(&str, "'g'"),
    model: default!(&str, "'default'"),
) -> Result<bool, Error> {
    if member == role {
        return Ok(true);
    }
    let m = Model::new_from_cached(model)?.ok_or_else(|| Error::ModelNotFound(model.to_owned()))?;
    let g = gtype
        .parse()
        .ok()
        .filter(|&g| m.role(g).is_some())
        .ok_or_else(|| Error::UnknownRoleDefinition {
            model: model.to_owned(),
            gtype: gtype.to_owned(),
        })?;
    let wildcard = m.wildcard(g).unwrap_or(dom);
    let allowed = Spi::connect(|client| {
        let prepared = m.prepared_has_links.borrow().get(&g).cloned();
        let statement = if let Some(s) = prepared {
            s
        } else {
            let types = [PgOid::BuiltIn(PgBuiltInOids::TEXTOID); 4];
            let s = Rc::new(client.prepare(&*m.has_link_query(g), &types)?.keep());
            m.prepared_has_links.borrow_mut().insert(g, s.clone());
            s
        };
        client
            .select(
                &*statement,
                Some(1),
                &[member.into(), role.into(), dom.into(), wildcard.into()],
            )?
            .first()
            .get_one::<bool>()
    })?;
    Ok(allowed.unwrap_or(false))
}

/// The rows of a role call, as `Model::closure_rows` gives them.
pub(crate) struct ClosureRows {
    /// FROM items, comma-separated.
    pub from: String,
    pub conds: String,
    /// The columns of the member and of the role.
    pub member: String,
    pub role: String,
}
