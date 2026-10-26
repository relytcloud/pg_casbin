//! Model catalog access: privilege switching, per-backend model cache and its invalidation.

use crate::compile::{Compiled, Rows, COMPILER_VERSION};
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
                "select oid, relowner from pg_catalog.pg_class where oid = 'rbac.model'::pg_catalog.regclass",
                Some(1),
                &[],
            )?
            .first()
            .get_two::<pg_sys::Oid, pg_sys::Oid>()
        })
        .or_error();
        MODEL_RELID.set(relid.expect("rbac.model exists"));
        OWNER.set(owner.expect("rbac.model has an owner"));
    }
    MODEL_RELID.get()
}

/// Runs `f` as the extension owner with a fixed search_path, so callers need no
/// privileges on rbac tables and cannot redirect name resolution.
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
pub fn load_compiled(client: &SpiClient, name: &str) -> Option<Compiled> {
    let t = client
        .select(
            "select compiled, compiler_version from rbac.model where name = $1",
            Some(1),
            &[name.into()],
        )
        .or_error();
    if t.is_empty() {
        return None;
    }
    let (json, version) = t.first().get_two::<JsonB, i32>().or_error();
    if version != Some(COMPILER_VERSION) {
        error!("model \"{name}\" was compiled by an older pg_rbac; run rbac.alter_model to recompile it");
    }
    Some(serde_json::from_value(json.expect("compiled is not null").0).or_error())
}

pub fn exists(client: &SpiClient, name: &str) -> bool {
    load_compiled(client, name).is_some()
}

/// Cached model for `name`; call inside `privileged`.
pub fn model(name: &str) -> Rc<Loaded> {
    check_stale();
    if let Some(m) = MODELS.with(|m| m.borrow().get(name).cloned()) {
        return m;
    }
    let c = Spi::connect(|client| load_compiled(client, name))
        .unwrap_or_else(|| error!("model \"{name}\" does not exist"));
    let m = Rc::new(Loaded { c, stmts: RefCell::new(HashMap::new()) });
    MODELS.with(|ms| ms.borrow_mut().insert(name.to_owned(), m.clone()));
    m
}

pub struct Loaded {
    pub c: Compiled,
    /// Prepared check (None) and set-form (Some(field)) statements.
    stmts: RefCell<HashMap<Option<usize>, Rc<OwnedPreparedStatement>>>,
}

impl Loaded {
    fn sql(&self, hole: Option<usize>) -> String {
        match hole {
            None => {
                let Rows { allow, deny } = &self.c.templates.check;
                match deny {
                    Some(d) => format!("select exists ({allow}) and not exists ({d})"),
                    None => format!("select exists ({allow})"),
                }
            }
            Some(h) => {
                let Rows { allow, deny } = &self.c.templates.set[&self.c.request[h]];
                match deny {
                    Some(d) => format!("({allow}) except ({d})"),
                    None => format!("select distinct v from ({allow}) s"),
                }
            }
        }
    }

    fn stmt(&self, client: &SpiClient, hole: Option<usize>) -> Rc<OwnedPreparedStatement> {
        if let Some(s) = self.stmts.borrow().get(&hole) {
            return s.clone();
        }
        let types = vec![PgOid::BuiltIn(PgBuiltInOids::TEXTOID); self.c.request.len()];
        let s = Rc::new(client.prepare(self.sql(hole).as_str(), &types).or_error().keep());
        self.stmts.borrow_mut().insert(hole, s.clone());
        s
    }

    pub fn check(&self, request: &[&str]) -> bool {
        Spi::connect(|client| {
            let args: Vec<DatumWithOid> = request.iter().map(|v| (*v).into()).collect();
            client
                .select(&*self.stmt(client, None), Some(1), &args)?
                .first()
                .get_one::<bool>()
        })
        .or_error()
        .unwrap_or(false)
    }

    pub fn set(&self, request: &[Option<&str>], hole: usize) -> Vec<String> {
        Spi::connect(|client| {
            let args: Vec<DatumWithOid> = request.iter().map(|v| (*v).into()).collect();
            client
                .select(&*self.stmt(client, Some(hole)), None, &args)?
                .map(|row| row.get::<String>(1).map(|v| v.unwrap_or_default()))
                .collect::<Result<Vec<_>, _>>()
        })
        .or_error()
    }
}
