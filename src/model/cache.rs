//! This backend's compiled models, dropped when pgcasbin.model changes.

use super::Model;
use super::lifecycle::{self, compile_stored};
use crate::EXTSCHEMA;
use crate::pg::UnwrapOrPgError;
use pgrx::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

impl Model {
    /// The model `name` from this backend's cache, compiled from pgcasbin.model on first use; None
    /// if there is no such model.
    pub fn cached(name: &str) -> Result<Option<Rc<Self>>, crate::Error> {
        // Drops the cached models if pgcasbin.model changed.
        let _ = model_relid_and_owner();
        if let Some(model) = MODELS.with(|cache| cache.borrow_mut().get(name)) {
            return Ok(Some(model));
        }
        let model = Spi::connect(|client| {
            #[allow(deprecated)]
            let stored =
                client.select(&lifecycle::stored_model_query(""), Some(1), &[name.into()])?;
            compile_stored(name, stored)
        })?;
        let Some(model) = model else {
            return Ok(None);
        };
        let model = Rc::new(model);
        MODELS.with(|cache| cache.borrow_mut().insert(name, model.clone()));
        Ok(Some(model))
    }

    /// Drops model `name` from this backend's cache.
    pub(super) fn forget_cached(name: &str) {
        MODELS.with(|cache| cache.borrow_mut().models.remove(name));
    }
}

thread_local! {
    /// pgcasbin.model's oid and owner, InvalidOid until read and again once pgcasbin.model changes,
    /// when [`MODELS`] is dropped at the next access as well.
    static CATALOG: Cell<(pg_sys::Oid, pg_sys::Oid)> =
        const { Cell::new((pg_sys::InvalidOid, pg_sys::InvalidOid)) };
    /// This backend's compiled models.
    static MODELS: RefCell<ModelCache> = RefCell::default();
}

/// Compiled models by name, dropping the least recently used beyond [`Self::CAPACITY`].
#[derive(Default)]
struct ModelCache {
    /// Each model with the [`clock`](Self::clock) of its last use.
    models: HashMap<String, (Rc<Model>, u64)>,
    /// Uses so far, which orders them.
    clock: u64,
}

impl ModelCache {
    /// The compiled models each backend keeps.
    const CAPACITY: usize = 64;

    fn get(&mut self, name: &str) -> Option<Rc<Model>> {
        self.clock += 1;
        let (model, used) = self.models.get_mut(name)?;
        *used = self.clock;
        Some(model.clone())
    }

    fn insert(&mut self, name: &str, model: Rc<Model>) {
        if self.models.len() >= Self::CAPACITY
            && let Some(least_recently_used) = self
                .models
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(name, _)| name.clone())
        {
            self.models.remove(&least_recently_used);
        }
        self.clock += 1;
        self.models.insert(name.to_owned(), (model, self.clock));
    }

    fn clear(&mut self) {
        self.models.clear();
    }
}

unsafe extern "C-unwind" fn on_relcache(_arg: pg_sys::Datum, relid: pg_sys::Oid) {
    if relid == pg_sys::InvalidOid || CATALOG.with(|cell| cell.get().0 == relid) {
        CATALOG.take();
    }
}

/// Clears this backend's cached models when pgcasbin.model changes (see [`invalidate_model_relcache`]).
pub fn register_relcache_callback() {
    unsafe { pg_sys::CacheRegisterRelcacheCallback(Some(on_relcache), pg_sys::Datum::from(0)) }
}

/// Makes every backend drop its cached models at its next access.
pub(super) fn invalidate_model_relcache() {
    unsafe { pg_sys::CacheInvalidateRelcacheByRelid(model_relid_and_owner().0) }
}

/// (relid, owner) of relation `pgcasbin.model`, read on first call and again after it changes,
/// which also drops the cached models.
pub fn model_relid_and_owner() -> (pg_sys::Oid, pg_sys::Oid) {
    let catalog = CATALOG.get();
    if catalog.0 != pg_sys::InvalidOid {
        catalog
    } else {
        MODELS.with(|cache| cache.borrow_mut().clear());
        let (relid, owner) = Spi::connect(|client| {
            client.select(
                &format!("select oid, relowner from pg_catalog.pg_class where oid = '{EXTSCHEMA}.model'::pg_catalog.regclass"),
                Some(1),
                &[],
            )?
            .first()
            .get_two::<pg_sys::Oid, pg_sys::Oid>()
        })
        .unwrap_or_pg_error();
        let catalog = (
            relid.expect("the model table exists"),
            owner.expect("the model table has an owner"),
        );
        CATALOG.set(catalog);
        catalog
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{RBAC, compile};
    use super::*;

    #[test]
    fn model_cache_drops_the_least_recently_used() {
        let model = Rc::new(compile(RBAC, 10, None).unwrap());
        let mut cache = ModelCache::default();
        for i in 0..ModelCache::CAPACITY {
            cache.insert(&format!("m{i}"), model.clone());
        }
        assert!(cache.get("m0").is_some());
        cache.insert("new", model);
        assert_eq!(cache.models.len(), ModelCache::CAPACITY);
        assert!(cache.get("m0").is_some(), "used recently");
        assert!(cache.get("m1").is_none(), "least recently used");
        assert!(cache.get("new").is_some());
    }
}
