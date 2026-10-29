//! Model catalog access: privilege switching, per-backend model cache and its invalidation.

use crate::model::{bind, Model, COMPILER_VERSION};
use pgrx::prelude::*;
use pgrx::spi::{OwnedPreparedStatement, SpiClient};
use pgrx::datum::DatumWithOid;
use pgrx::{JsonB, PgBuiltInOids, PgOid};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fmt::Display;
use std::rc::Rc;

thread_local! {
    static STALE: Cell<bool> = const { Cell::new(false) };
    static MODEL_RELID: Cell<pg_sys::Oid> = const { Cell::new(pg_sys::InvalidOid) };
    static OWNER: Cell<pg_sys::Oid> = const { Cell::new(pg_sys::InvalidOid) };
    static MODELS: RefCell<HashMap<String, Rc<Loaded>>> = RefCell::new(HashMap::new());
}

pub trait OrError<T> {
    fn or_error(self) -> T;
}

impl<T, E: Display> OrError<T> for Result<T, E> {
    fn or_error(self) -> T {
        self.unwrap_or_else(|e| error!("{e}"))
    }
}

unsafe extern "C-unwind" fn on_relcache(_arg: pg_sys::Datum, relid: pg_sys::Oid) {
    let model = MODEL_RELID.get();
    if relid == pg_sys::InvalidOid || model == pg_sys::InvalidOid || relid == model {
        STALE.set(true);
    }
}

pub fn register_invalidation() {
    unsafe { pg_sys::CacheRegisterRelcacheCallback(Some(on_relcache), pg_sys::Datum::from(0)) }
}

/// Makes every backend drop its cached models at its next access.
pub fn invalidate() {
    unsafe { pg_sys::CacheInvalidateRelcacheByRelid(model_relid()) }
}

fn check_stale() {
    if STALE.replace(false) {
        MODELS.with(|m| m.borrow_mut().clear());
        OWNER.set(pg_sys::InvalidOid);
    }
}

fn model_relid() -> pg_sys::Oid {
    check_stale();
    if OWNER.get() == pg_sys::InvalidOid {
        let (relid, owner) = Spi::connect(|c| {
            c.select(
                "select oid, relowner from pg_catalog.pg_class where oid = 'casbin.model'::pg_catalog.regclass",
                Some(1),
                &[],
            )?
            .first()
            .get_two::<pg_sys::Oid, pg_sys::Oid>()
        })
        .or_error();
        MODEL_RELID.set(relid.expect("casbin.model exists"));
        OWNER.set(owner.expect("casbin.model has an owner"));
    }
    MODEL_RELID.get()
}

/// Runs `f` as the extension owner with a fixed search_path, so callers need no
/// privileges on casbin tables and cannot redirect name resolution.
pub fn privileged<R>(f: impl FnOnce() -> R) -> R {
    model_relid();
    let owner = OWNER.get();
    unsafe {
        let (mut uid, mut ctx) = (pg_sys::InvalidOid, 0);
        pg_sys::GetUserIdAndSecContext(&mut uid, &mut ctx);
        pg_sys::SetUserIdAndSecContext(owner, ctx | pg_sys::SECURITY_LOCAL_USERID_CHANGE as i32);
        let nest = pg_sys::NewGUCNestLevel();
        pg_sys::set_config_option(
            c"search_path".as_ptr(),
            c"pg_catalog, pg_temp".as_ptr(),
            pg_sys::GucContext::PGC_USERSET,
            pg_sys::GucSource::PGC_S_SESSION,
            pg_sys::GucAction::GUC_ACTION_SAVE,
            true,
            0,
            false,
        );
        let r = f();
        pg_sys::AtEOXact_GUC(true, nest);
        pg_sys::SetUserIdAndSecContext(uid, ctx);
        r
    }
}

/// Reads a model's compiled form, bypassing the cache.
pub fn load_compiled(client: &SpiClient, name: &str) -> Option<Model> {
    let t = client
        .select(
            "select compiled, compiler_version from casbin.model where name = $1",
            Some(1),
            &[name.into()],
        )
        .or_error();
    if t.is_empty() {
        return None;
    }
    let (json, version) = t.first().get_two::<JsonB, i32>().or_error();
    if version != Some(COMPILER_VERSION) {
        error!("model \"{name}\" was compiled by an older pg_casbin; run casbin.alter_model to recompile it");
    }
    Some(serde_json::from_value(json.expect("compiled is not null").0).or_error())
}

pub fn exists(client: &SpiClient, name: &str) -> bool {
    load_compiled(client, name).is_some()
}

/// Cached model for `name`; call inside `privileged`.
pub fn model(name: &str) -> Rc<Loaded> {
    try_model(name).unwrap_or_else(|| error!("model \"{name}\" does not exist"))
}

/// Cached model for `name`, or None if it does not exist.
pub fn try_model(name: &str) -> Option<Rc<Loaded>> {
    check_stale();
    if let Some(m) = MODELS.with(|m| m.borrow().get(name).cloned()) {
        return Some(m);
    }
    let c = Spi::connect(|client| load_compiled(client, name))?;
    let m = Rc::new(Loaded { check_sql: bind(&c.check, name), c, check: RefCell::new(None) });
    MODELS.with(|ms| ms.borrow_mut().insert(name.to_owned(), m.clone()));
    Some(m)
}

/// The extension owner, as whom rule tables are read on behalf of callers.
pub fn owner() -> pg_sys::Oid {
    model_relid();
    OWNER.get()
}

pub struct Loaded {
    pub c: Model,
    /// `c.check` for this model.
    pub check_sql: String,
    check: RefCell<Option<Rc<OwnedPreparedStatement>>>,
}

impl Loaded {
    pub fn check(&self, request: &[&str]) -> bool {
        Spi::connect(|client| {
            let stmt = self.check.borrow().clone();
            let stmt = match stmt {
                Some(s) => s,
                None => {
                    let types = vec![PgOid::BuiltIn(PgBuiltInOids::TEXTOID); self.c.request.len()];
                    let s = Rc::new(client.prepare(self.check_sql.as_str(), &types)?.keep());
                    *self.check.borrow_mut() = Some(s.clone());
                    s
                }
            };
            let args: Vec<DatumWithOid> = request.iter().map(|v| (*v).into()).collect();
            client.select(&*stmt, Some(1), &args)?.first().get_one::<bool>()
        })
        .or_error()
        .unwrap_or(false)
    }
}

/// Field names of rule type `ptype`, or None if the model or type does not exist.
pub fn fields(model: &str, ptype: &str) -> Option<Vec<String>> {
    Spi::connect(|client| load_compiled(client, model))?.field_names(ptype)
}
