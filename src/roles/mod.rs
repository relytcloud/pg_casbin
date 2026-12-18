//! Tables derived from role links, which make enforce fast, and their incremental maintenance:
//! each role definition's transitive closure (`closure`), or with `deep`, its materialized paths
//! (`paths`), and subject levels (`levels`) for subjectPriority models.
//!
//! A statement trigger on the rule tables reads the changed links from its transition tables and
//! recomputes only the rows those changes can affect, at a cost that follows the rows recomputed
//! rather than the size of the model. Concurrent updates lock the nodes they touch (`lock`), so
//! only overlapping ones wait for each other. With `pgcasbin.defer_maintenance` the trigger only logs
//! the changes, and the tables catch up at commit (`deferred`).

mod closure;
mod deferred;
mod levels;
mod lock;
mod paths;

use crate::EXTSCHEMA;
use crate::Error;
use crate::model::{Effect, Key, Model, PType, Prepared};
use closure::TreeLinkMode;
use itertools::{Either, Itertools};
use lock::IvmMode;
use pgrx::prelude::*;
use pgrx::spi::{OwnedPreparedStatement, SpiClient};
use pgrx::{GucContext, GucFlags, GucRegistry, GucSetting};
use std::cell::Cell;
use std::fmt;
use std::rc::Rc;

/// A table derived from a model's role links, named `{prefix}_{model}__{gtype}`, or
/// `{prefix}_{model}` for subject levels.
#[derive(Clone, Copy, strum::EnumDiscriminants)]
#[strum_discriminants(
    name(DerivedKind),
    vis(pub(crate)),
    derive(Hash, strum::EnumIter, strum::IntoStaticStr)
)]
pub enum DerivedTable<'model> {
    #[strum_discriminants(strum(serialize = "_role_closure"))]
    Closure(&'model Model, Key<'g'>),
    #[strum_discriminants(strum(serialize = "_role_node"))]
    Node(&'model Model, Key<'g'>),
    #[strum_discriminants(strum(serialize = "_role_path"))]
    Path(&'model Model, Key<'g'>),
    #[strum_discriminants(strum(serialize = "_subject_level"))]
    SubjectLevel(&'model Model),
}

impl<'model> DerivedTable<'model> {
    fn prefix(self) -> &'static str {
        DerivedKind::from(self).into()
    }

    /// The name without the schema.
    pub fn relname(self) -> impl fmt::Display + 'model {
        fmt::from_fn(move |f| match self {
            Self::Closure(model, gtype) | Self::Node(model, gtype) | Self::Path(model, gtype) => {
                write!(
                    f,
                    "{prefix}_{name}__{gtype}",
                    prefix = self.prefix(),
                    name = model.name
                )
            }
            Self::SubjectLevel(model) => {
                write!(
                    f,
                    "{prefix}_{name}",
                    prefix = self.prefix(),
                    name = model.name
                )
            }
        })
    }

    pub fn create_stmt(self) -> String {
        match self {
            Self::Closure(model, gtype) => model.create_closure_table_stmt(gtype),
            Self::Node(model, gtype) => model.create_node_table_stmt(gtype),
            Self::Path(model, gtype) => model.create_path_table_stmt(gtype),
            Self::SubjectLevel(model) => model.create_subject_level_table_stmt(),
        }
    }
}

impl fmt::Display for DerivedTable<'_> {
    /// The qualified name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{EXTSCHEMA}.{relname}", relname = self.relname())
    }
}

/// `pgcasbin.cache_ivm_plans`: whether maintenance statements are prepared once per session.
static CACHE_IVM_PLANS: GucSetting<bool> = GucSetting::<bool>::new(false);

/// What `refresh` brings a model's derived tables up to date with.
#[derive(Clone, Copy)]
pub(crate) enum Changed<'rows> {
    /// Anything: all of them are rebuilt.
    Model,
    /// All rules of a rule type, as by TRUNCATE: what they derive is rebuilt.
    RuleType(PType),
    Rows(Changes<'rows>),
}

/// The rows a statement on rule tables changed: the rule type, its transition tables of new and
/// of old rows, and the counts of those rows, of an UPDATE before its unchanged rows are dropped.
#[derive(Clone, Copy)]
pub(crate) struct Changes<'rows> {
    ptype: PType,
    new_rows: Option<&'rows str>,
    old_rows: Option<&'rows str>,
    new_count: i64,
    old_count: i64,
}

impl<'rows> Changes<'rows> {
    fn tables(&self) -> Vec<&'rows str> {
        itertools::chain!(self.new_rows, self.old_rows).collect()
    }
}

/// The channel notified after a model's rules change, with the model's name as payload.
const NOTIFY_CHANNEL: &str = "casbin_policy";

/// The closure and path maintenance statements, keys of their prepared plans; a role definition
/// runs either the closure or the path variant of `Update`, so they share keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum IvmStmt {
    Changed,
    Wildcard,
    Lock { skip_locked: bool },
    Update,
    TreeLink(TreeLinkMode),
    NewRoles,
    OldRoles,
    OldRolesLock,
    OldRolesSelf,
    Reflexive(PType, ReflexiveStep),
}

/// The statements keeping the reflexive rows of a rule type's values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum ReflexiveStep {
    Insert,
    Lock,
    Delete,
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

/// The rows of a role call, as `Model::closure_rows` gives them.
pub(crate) struct ClosureRows {
    /// A FROM item, or a join of two.
    pub from_clause: String,
    pub where_clause: String,
    /// The columns of the member and of the role.
    pub member: String,
    pub role: String,
}

impl ClosureRows {
    /// `from_clause` as one item of a join.
    pub fn join_item(&self) -> String {
        if self.from_clause.contains(" join ") {
            format!("({from_clause})", from_clause = self.from_clause)
        } else {
            self.from_clause.clone()
        }
    }
}

impl Model {
    /// The model's materialized tables: per role definition, its closure, its lockable nodes and
    /// the paths of a deep tree, and the subject levels of a subjectPriority model.
    pub fn derived_table_iter(&self) -> impl Iterator<Item = DerivedTable<'_>> {
        gen move {
            for gtype in self.role_keys() {
                yield DerivedTable::Closure(self, gtype);
                yield DerivedTable::Node(self, gtype);
                if self.is_deep(gtype) {
                    yield DerivedTable::Path(self, gtype);
                }
            }
            if self.effects.contains(&Effect::SubjectPriority) {
                yield DerivedTable::SubjectLevel(self);
            }
        }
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
    fn reflexive_delete_stmts(&self, gtype: Key<'g'>, values_query: &str) -> [String; 2] {
        if self.is_deep(gtype) {
            self.path_reflexive_delete_stmts(gtype, values_query)
        } else {
            self.closure_reflexive_delete_stmts(gtype, values_query)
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
    fn reflexive_values_query(&self, gtype: Key<'g'>) -> Option<String> {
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

    /// The anchors of leafy role definition `gtype`'s members, as a FROM item with columns member,
    /// anchor and, with a domain, dom: a member reaches what its anchors, its roles and itself if
    /// it has depth-0 rows, reach in the closure, which holds rows of roles only.
    fn anchor_subquery(&self, gtype: Key<'g'>) -> String {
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
    fn has_link_query(&self, gtype: Key<'g'>) -> String {
        if self.is_deep(gtype) {
            self.path_has_link_query(gtype)
        } else {
            self.closure_has_link_query(gtype)
        }
    }

    /// The `changed_links(member, role, dom)` CTE: the links a statement changed, from its
    /// transition tables, read once however many CTEs look at them.
    fn changed_links_cte(&self, gtype: Key<'g'>, transition_tables: &[&str]) -> String {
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

    /// Statement `stmt` of closure or path maintenance for role definition `gtype` and the
    /// transition `tables` a trigger registered, prepared from `sql`. With
    /// `pgcasbin.cache_ivm_plans` it is kept with the cached model, as planning costs more than
    /// running it for small changes, and prepared again once a table it reads outgrows the plan.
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

    /// Runs statement `stmt` of `ivm_plan`, one without arguments.
    fn run_ivm_stmt(
        &self,
        client: &mut SpiClient,
        stmt: IvmStmt,
        gtype: Key<'g'>,
        tables: &[&str],
        sql: impl FnOnce() -> String,
    ) -> Result<(), Error> {
        let plan = self.ivm_plan(client, stmt, gtype, tables, &[], sql)?;
        client.update(&*plan, None, &[])?;
        Ok(())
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
        self.cached_plan(client, key, std::iter::empty, &[], sql)
    }

    /// The statement `key` in `ivm_plans`, prepared from `sql` unless kept and not outgrown, with
    /// the sizes of the `read` tables; prepared every time unless `pgcasbin.cache_ivm_plans`.
    fn cached_plan<I: IntoIterator<Item = String>>(
        &self,
        client: &SpiClient,
        key: IvmPlanKey,
        read: impl FnOnce() -> I,
        args: &[PgOid],
        sql: impl FnOnce() -> String,
    ) -> Result<Rc<OwnedPreparedStatement>, Error> {
        if !CACHE_IVM_PLANS.get() {
            return Ok(Rc::new(client.prepare_mut(sql().as_str(), args)?.keep()));
        }
        let plan = self.kept_ivm_plan(key, IvmPlan::outgrown, || {
            let pages = read()
                .into_iter()
                .map(|table| {
                    let oid = crate::pg::relation_oid(&table);
                    (oid, relation_pages(oid))
                })
                .collect();
            Ok::<_, Error>(Rc::new(IvmPlan {
                statement: Rc::new(client.prepare_mut(sql().as_str(), args)?.keep()),
                pages,
                uses: Cell::new(0),
            }))
        })?;
        Ok(plan.statement.clone())
    }

    /// The tables closure maintenance of role definition `gtype` reads: its closure, its nodes, its
    /// links, and the rules whose values have reflexive closure rows.
    fn ivm_tables(&self, gtype: Key<'g'>) -> impl Iterator<Item = String> + '_ {
        [
            self.closure_table(gtype).to_string(),
            self.node_table(gtype).to_string(),
            self.rule_table(gtype).to_string(),
        ]
        .into_iter()
        .chain(
            self.is_deep(gtype)
                .then(|| self.path_table(gtype).to_string()),
        )
        .chain(
            self.reflexive_columns(gtype)
                .iter()
                .map(|&(p, _)| self.rule_table(p).to_string())
                .unique(),
        )
    }
}

pub fn register_gucs() {
    GucRegistry::define_bool_guc(
        c"pgcasbin.cache_ivm_plans",
        c"Keeps the statements that maintain role closures prepared in each session.",
        c"Saves planning them on every change of role links or rules, which is most of the cost of small changes; off plans them for the tables' current sizes every time.",
        &CACHE_IVM_PLANS,
        GucContext::Userset,
        GucFlags::default(),
    );
    deferred::register_gucs();
}

pub fn register_xact_callbacks() {
    deferred::register_xact_callbacks();
}

/// Brings the derived tables up to date as a commit would; tests run inside one transaction.
#[cfg(any(test, feature = "pg_test"))]
pub(crate) fn flush_deferred() {
    deferred::flush();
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
    let Some(compiled) = Model::cached(model)? else {
        return Ok(None);
    };
    let (new_rows, old_rows) = (
        trigger.new_transition_table_name()?,
        trigger.old_transition_table_name()?,
    );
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
    if new_count + old_count == 0 && (new_rows.is_some() || old_rows.is_some()) {
        return Ok(None);
    }
    if deferred::is_deferring() {
        deferred::log_changes(
            trigger_data as *mut pg_sys::TriggerData,
            &compiled,
            ptype,
            new_rows,
            old_rows,
            (new_count + old_count) as usize,
        )?;
        return Ok(None);
    }
    // An UPDATE that leaves rows' fields as they were, of extra columns say, changes nothing that
    // checks read.
    let fields = compiled.field_columns(ptype).join(", ");
    let rows_not_in = |rows: &str, other: &str| {
        format!("(SELECT {fields} FROM {rows} EXCEPT SELECT {fields} FROM {other})")
    };
    let (new_rows, old_rows) = match (new_rows, old_rows) {
        (Some(new), Some(old)) => (Some(rows_not_in(new, old)), Some(rows_not_in(old, new))),
        (new, old) => (new.map(str::to_owned), old.map(str::to_owned)),
    };
    let changes = Changes {
        ptype,
        new_rows: new_rows.as_deref(),
        old_rows: old_rows.as_deref(),
        new_count,
        old_count,
    };
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), Error> {
        let tables = changes.tables();
        if tables.is_empty() {
            return refresh(client, &compiled, Changed::RuleType(ptype));
        }
        unsafe {
            pg_sys::SPI_register_trigger_data(trigger_data as *mut pg_sys::TriggerData);
        }
        if let [new_rows, old_rows] = tables[..] {
            let changed = compiled.transition_plan(client, IvmStmt::Changed, &tables, || {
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
        refresh(client, &compiled, Changed::Rows(changes))
    })?;
    Ok(None)
}

/// Brings `compiled`'s role closures and subject levels up to date with `changed` and notifies
/// listeners. Only the closure rows that changed rows can affect are recomputed.
pub(crate) fn refresh(
    client: &mut SpiClient,
    compiled: &Model,
    changed: Changed,
) -> Result<(), Error> {
    let (ptype, changed) = match changed {
        Changed::Model => (None, None),
        Changed::RuleType(ptype) => (Some(ptype), None),
        Changed::Rows(changes) => (Some(changes.ptype), Some(changes)),
    };
    let gtypes = compiled
        .role_keys()
        .filter(|&gtype| {
            ptype.is_none_or(|ptype| {
                // A truncated policy table leaves self rows of its values to drop.
                let truncated_values = changed.is_none()
                    && compiled
                        .reflexive_columns(gtype)
                        .iter()
                        .any(|&(p, _)| PType::from(p) == ptype);
                PType::from(gtype) == ptype || truncated_values
            })
        })
        .collect_vec();
    let tables = changed.map(|changes| changes.tables());
    for &gtype in &gtypes {
        // Updates look rows up per changed link, by index however small the planner finds a table:
        // a scan of it per link of a large statement would cost their product.
        // SAFETY: a Postgres global, used by this backend's thread only.
        unsafe {
            crate::pg::scope(&raw mut pg_sys::enable_seqscan, tables.is_none(), || {
                match lock::lock_update(client, compiled, gtype, tables.as_deref())? {
                    IvmMode::Rebuild => compiled
                        .rebuild_stmt_iter(gtype)
                        .try_for_each(|stmt| client.update(&stmt, None, &[]).map(drop))?,
                    IvmMode::Update => {
                        let changes = changed.expect("transition tables come with changes");
                        if compiled.is_deep(gtype) {
                            paths::update(client, compiled, gtype, changes)?;
                        } else {
                            closure::update(client, compiled, gtype, changes)?;
                        }
                    }
                }
                Ok::<_, Error>(())
            })
        }?;
    }
    // Reflexive rows follow the values of the rules' reflexive columns. Both writes lock the rows
    // they touch, and the delete looks for rules still holding a value in a later statement than
    // its lock, so a concurrent rule with the same value keeps its row or adds it again.
    if let Some(changes) = changed {
        for gtype in compiled.role_keys() {
            let changed_columns = compiled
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
                            column = compiled.field_columns(p)[j]
                        )
                    })
                    .join(" UNION ")
            };
            let ptype = changes.ptype;
            if let Some(new_rows) = changes.new_rows {
                compiled.run_ivm_stmt(
                    client,
                    IvmStmt::Reflexive(ptype, ReflexiveStep::Insert),
                    gtype,
                    &[new_rows],
                    || compiled.reflexive_insert_stmt(gtype, &values_query(new_rows)),
                )?;
            }
            // Under REPEATABLE READ and SERIALIZABLE the snapshot cannot see a rule committed while
            // waiting for the lock, so rows are left, which still hold.
            let fixed_snapshot = crate::pg::fixed_snapshot();
            if let Some(old_rows) = changes.old_rows.filter(|_| !fixed_snapshot) {
                let [lock, delete] =
                    compiled.reflexive_delete_stmts(gtype, &values_query(old_rows));
                [
                    (IvmStmt::Reflexive(ptype, ReflexiveStep::Lock), lock),
                    (IvmStmt::Reflexive(ptype, ReflexiveStep::Delete), delete),
                ]
                .into_iter()
                .try_for_each(|(stmt, sql)| {
                    compiled.run_ivm_stmt(client, stmt, gtype, &[old_rows], || sql)
                })?;
            }
        }
    }
    if gtypes.contains(&Key::default()) && compiled.effects.contains(&Effect::SubjectPriority) {
        client.update(&compiled.subject_levels_stmt(), None, &[])?;
    }
    let model = compiled.name.as_str();
    unsafe {
        pgrx::direct_function_call_as_datum(
            pg_sys::pg_notify,
            &[NOTIFY_CHANNEL.into_datum(), model.into_datum()],
        );
    }
    Ok(())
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
    let compiled = Model::cached(model)?.ok_or_else(|| Error::ModelNotFound(model.to_owned()))?;
    let g = gtype
        .parse()
        .ok()
        .filter(|&g| compiled.role(g).is_some())
        .ok_or_else(|| Error::UnknownRoleDefinition {
            model: model.to_owned(),
            gtype: gtype.to_owned(),
        })?;
    let wildcard = compiled.wildcard(g).unwrap_or(dom);
    let allowed = compiled.select_prepared(
        Some(Prepared::HasLink(g)),
        &[member.into(), role.into(), dom.into(), wildcard.into()],
        || compiled.has_link_query(g),
    )?;
    Ok(allowed.unwrap_or(false))
}
