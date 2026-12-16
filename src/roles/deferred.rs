//! Deferred maintenance: with `pgcasbin.defer_maintenance`, a statement on a rule table only logs
//! the rows it changed, and the derived tables catch up once, right before the transaction
//! commits, as `SET CONSTRAINTS ... DEFERRED` postpones checks. Until then the transaction's own
//! checks read the role links as they were.

use super::Changes;
use crate::Error;
use crate::model::{Model, PType};
use crate::pg::UnwrapOrPgError;
use itertools::Itertools;
use pgrx::prelude::*;
use pgrx::{GucContext, GucFlags, GucRegistry, GucSetting};
use std::cell::RefCell;
use std::ffi::{CStr, CString, c_void};

/// `pgcasbin.defer_maintenance`: whether derived tables are brought up to date at commit.
static DEFER_MAINTENANCE: GucSetting<bool> = GucSetting::<bool>::new(false);

/// `pgcasbin.deferred_rows_limit`: a transaction that changed more rows of a rule table than this
/// stops logging them and rebuilds what the table derives.
static DEFERRED_ROWS_LIMIT: GucSetting<i32> = GucSetting::<i32>::new(100_000);

/// The names the netted rows of a rule table go by in maintenance statements.
const NEW_ROWS: &CStr = c"deferred_new_rows";
const OLD_ROWS: &CStr = c"deferred_old_rows";

/// A rule table this transaction changed without updating what it derives.
struct StaleTable {
    model: String,
    ptype: PType,
    logged_rows: usize,
    rebuild: bool,
}

/// The fields of a row a statement added to or removed from a rule table.
struct LoggedRow {
    /// Index into `Pending::tables`.
    table: usize,
    added: bool,
    fields: Vec<String>,
}

/// What this transaction changed in rule tables since their derived tables were current.
#[derive(Default)]
struct Pending {
    tables: Vec<StaleTable>,
    /// Changed rows in statement order.
    log: Vec<LoggedRow>,
    /// The length of `log` when each open subtransaction started.
    savepoints: Vec<(pg_sys::SubTransactionId, usize)>,
}

thread_local! {
    static PENDING: RefCell<Pending> = RefCell::default();
}

impl Pending {
    fn table_index(&mut self, model: &str, ptype: PType) -> usize {
        let found = self
            .tables
            .iter()
            .position(|table| table.model == model && table.ptype == ptype);
        found.unwrap_or_else(|| {
            self.tables.push(StaleTable {
                model: model.to_owned(),
                ptype,
                logged_rows: 0,
                rebuild: false,
            });
            self.tables.len() - 1
        })
    }

    /// Forgets the rows logged since subtransaction `subid` started. Rebuilds it asked for stay:
    /// they only cost time.
    fn roll_back_to(&mut self, subid: pg_sys::SubTransactionId) {
        let Some(logged) = self.take_savepoint(subid) else {
            return;
        };
        for row in self.log.drain(logged..) {
            self.tables[row.table].logged_rows -= 1;
        }
    }

    fn take_savepoint(&mut self, subid: pg_sys::SubTransactionId) -> Option<usize> {
        let position = self.savepoints.iter().rposition(|&(id, _)| id == subid)?;
        let (_, logged) = self.savepoints[position];
        self.savepoints.truncate(position);
        Some(logged)
    }
}

pub(super) fn register_gucs() {
    GucRegistry::define_bool_guc(
        c"pgcasbin.defer_maintenance",
        c"Brings role closures up to date when the transaction commits instead of after each statement.",
        c"Saves maintaining them per statement in transactions of many small writes; until commit, checks in the transaction read the role links as they were. Turning it off in a transaction that has deferred changes takes effect from the next one.",
        &DEFER_MAINTENANCE,
        GucContext::Userset,
        GucFlags::default(),
    );
    GucRegistry::define_int_guc(
        c"pgcasbin.deferred_rows_limit",
        c"Changed rows of a rule table that a transaction logs for deferred maintenance.",
        c"A transaction changing more rebuilds the closures of that table at commit instead of updating them: a rebuild costs by the size of the model, an update by the rows changed, each of which is kept in memory until commit. 0 always rebuilds.",
        &DEFERRED_ROWS_LIMIT,
        0,
        i32::MAX,
        GucContext::Userset,
        GucFlags::default(),
    );
}

pub(super) fn register_xact_callbacks() {
    unsafe {
        pg_sys::RegisterXactCallback(Some(xact_changed), std::ptr::null_mut());
        pg_sys::RegisterSubXactCallback(Some(subxact_changed), std::ptr::null_mut());
    }
}

#[pg_guard]
unsafe extern "C-unwind" fn xact_changed(event: pg_sys::XactEvent::Type, _arg: *mut c_void) {
    match event {
        pg_sys::XactEvent::XACT_EVENT_PRE_COMMIT | pg_sys::XactEvent::XACT_EVENT_PRE_PREPARE => {
            flush();
        }
        pg_sys::XactEvent::XACT_EVENT_ABORT => drop(PENDING.take()),
        _ => {}
    }
}

#[pg_guard]
unsafe extern "C-unwind" fn subxact_changed(
    event: pg_sys::SubXactEvent::Type,
    subid: pg_sys::SubTransactionId,
    _parent_subid: pg_sys::SubTransactionId,
    _arg: *mut c_void,
) {
    PENDING.with_borrow_mut(|pending| match event {
        pg_sys::SubXactEvent::SUBXACT_EVENT_START_SUB => {
            pending.savepoints.push((subid, pending.log.len()));
        }
        pg_sys::SubXactEvent::SUBXACT_EVENT_COMMIT_SUB => {
            pending.take_savepoint(subid);
        }
        pg_sys::SubXactEvent::SUBXACT_EVENT_ABORT_SUB => pending.roll_back_to(subid),
        _ => {}
    });
}

/// Whether statements log their changes: with the setting on, and until commit once the
/// transaction has logged any, as maintaining now would read derived tables that are behind.
pub(super) fn is_deferring() -> bool {
    DEFER_MAINTENANCE.get() || PENDING.with_borrow(|pending| !pending.tables.is_empty())
}

/// Logs the rows a statement changed in rule type `ptype`'s table, read from the trigger's
/// transition tables; TRUNCATE has none and asks for a rebuild.
pub(super) fn log_changes(
    trigger_data: *mut pg_sys::TriggerData,
    model: &Model,
    ptype: PType,
    new_rows: Option<&str>,
    old_rows: Option<&str>,
    changed_rows: usize,
) -> Result<(), Error> {
    let table = PENDING.with_borrow_mut(|pending| {
        let table = pending.table_index(&model.name, ptype);
        let stale = &mut pending.tables[table];
        let truncated = new_rows.is_none() && old_rows.is_none();
        stale.rebuild |=
            truncated || stale.logged_rows + changed_rows > DEFERRED_ROWS_LIMIT.get() as usize;
        (!stale.rebuild).then_some(table)
    });
    let Some(table) = table else {
        return Ok(());
    };
    let columns = model.field_columns(ptype);
    let field_columns = columns.iter().join(", ");
    let rows = Spi::connect_mut(|client| -> Result<Vec<LoggedRow>, Error> {
        unsafe {
            pg_sys::SPI_register_trigger_data(trigger_data);
        }
        [(new_rows, true), (old_rows, false)]
            .into_iter()
            .filter_map(|(transition_table, added)| Some((transition_table?, added)))
            .map(|(transition_table, added)| {
                let rows = client.select(
                    &format!("SELECT {field_columns} FROM {transition_table}"),
                    None,
                    &[],
                )?;
                rows.map(|row| {
                    let fields = (1..=columns.len())
                        .map(|ordinal| Ok(row.get::<String>(ordinal)?.unwrap_or_default()))
                        .collect::<Result<_, Error>>()?;
                    Ok(LoggedRow {
                        table,
                        added,
                        fields,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()
            })
            .flatten_ok()
            .collect()
    })?;
    PENDING.with_borrow_mut(|pending| {
        pending.tables[table].logged_rows += rows.len();
        pending.log.extend(rows);
    });
    Ok(())
}

/// Brings the derived tables up to date with everything the transaction logged: per rule table,
/// one update for the rows that differ from the transaction's start, or the rebuild it asked for.
pub(super) fn flush() {
    let pending = PENDING.take();
    if pending.tables.is_empty() {
        return;
    }
    // A row added and removed again, or removed and added back, nets to nothing.
    let net_counts = pending
        .log
        .iter()
        .map(|row| {
            let change = if row.added { 1 } else { -1 };
            ((row.table, row.fields.as_slice()), change)
        })
        .into_grouping_map()
        .sum();
    let net_rows = |table: usize, added: bool| -> Vec<&[String]> {
        net_counts
            .iter()
            .filter(|&(&(logged_table, _), &net)| {
                logged_table == table && (net > 0) == added && net != 0
            })
            .map(|(&(_, fields), _)| fields)
            .collect()
    };
    // The planner needs a snapshot, and no statement is running to have set one.
    unsafe {
        pg_sys::PushActiveSnapshot(pg_sys::GetTransactionSnapshot());
    }
    // In one order in every transaction, so that concurrent commits do not deadlock.
    pending
        .tables
        .iter()
        .enumerate()
        .sorted_by_key(|(_, stale)| (&stale.model, stale.ptype.to_string()))
        .try_for_each(|(table, stale)| {
            refresh_table(stale, &net_rows(table, true), &net_rows(table, false))
        })
        .unwrap_or_pg_error();
    unsafe {
        pg_sys::PopActiveSnapshot();
    }
}

fn refresh_table(
    stale: &StaleTable,
    new_rows: &[&[String]],
    old_rows: &[&[String]],
) -> Result<(), Error> {
    let ptype = stale.ptype;
    let rebuilt = Changes {
        ptype,
        tables: &[],
        new_rows: None,
        old_rows: None,
        new_count: 0,
        old_count: 0,
    };
    // The model may have been dropped since, or created again with other definitions.
    let Some(model) = Model::cached(&stale.model)? else {
        return Ok(());
    };
    let Some(columns) = model.field_names(ptype) else {
        return Ok(());
    };
    let fits = |rows: &[&[String]]| rows.iter().all(|fields| fields.len() == columns.len());
    let rebuild = stale.rebuild || !fits(new_rows) || !fits(old_rows);
    if !rebuild && new_rows.is_empty() && old_rows.is_empty() {
        return Ok(());
    }
    crate::pg::Spi::privileged_connect_mut(|client| {
        if rebuild {
            return super::refresh(client, &stale.model, Some(rebuilt));
        }
        let registered = [(NEW_ROWS, new_rows), (OLD_ROWS, old_rows)].map(|(name, rows)| {
            (!rows.is_empty()).then(|| {
                unsafe { register_rows(name, &columns, rows) };
                name.to_str().expect("ASCII name")
            })
        });
        let tables = registered.iter().flatten().copied().collect_vec();
        let changes = Changes {
            tables: &tables,
            new_rows: registered[0],
            old_rows: registered[1],
            new_count: new_rows.len() as i64,
            old_count: old_rows.len() as i64,
            ..rebuilt
        };
        super::refresh(client, &stale.model, Some(changes))
    })
}

/// Makes `rows` of text `columns` readable as relation `name` by the statements of the current
/// SPI connection, as a trigger's transition tables are.
unsafe fn register_rows(name: &CStr, columns: &[&str], rows: &[&[String]]) {
    let tuple_desc = pg_sys::CreateTemplateTupleDesc(columns.len() as i32);
    for (ordinal, column) in (1..).zip(columns) {
        let column = CString::new(*column).expect("column name without NUL");
        pg_sys::TupleDescInitEntry(tuple_desc, ordinal, column.as_ptr(), pg_sys::TEXTOID, -1, 0);
    }
    let store = pg_sys::tuplestore_begin_heap(false, false, pg_sys::work_mem);
    let mut nulls = vec![false; columns.len()];
    for fields in rows {
        let mut values = fields
            .iter()
            .map(|field| field.as_str().into_datum().expect("text datum"))
            .collect_vec();
        pg_sys::tuplestore_putvalues(store, tuple_desc, values.as_mut_ptr(), nulls.as_mut_ptr());
    }
    let relation = pg_sys::palloc0(size_of::<pg_sys::EphemeralNamedRelationData>())
        .cast::<pg_sys::EphemeralNamedRelationData>();
    (*relation).md.name = pg_sys::pstrdup(name.as_ptr());
    (*relation).md.reliddesc = pg_sys::InvalidOid;
    (*relation).md.tupdesc = tuple_desc;
    (*relation).md.enrtype = pg_sys::EphemeralNameRelationType::ENR_NAMED_TUPLESTORE;
    (*relation).md.enrtuples = rows.len() as f64;
    (*relation).reldata = store.cast();
    let registered = pg_sys::SPI_register_relation(relation);
    assert_eq!(registered, pg_sys::SPI_OK_REL_REGISTER as i32);
}
