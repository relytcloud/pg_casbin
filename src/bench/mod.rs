//! `cargo pgrx bench`: pg_casbin against casbin-rs, and pg_casbin alone on file trees, groups,
//! top-k searches, recall, row-level security, wrapper functions and bulk loads; each file says what its
//! benches time.
//!
//! Compare fitting in memory with spilling out of shared_buffers:
//!
//!     cargo pgrx bench --group-name memory --postgresql-conf shared_buffers=4GB
//!     cargo pgrx bench --group-name disk --postgresql-conf shared_buffers=8MB
//!
//! The `bm25_` benches need pg_search preloaded, and the `vector_` ones pgvector installed:
//!
//!     cargo pgrx bench pg17 topk --postgresql-conf shared_preload_libraries=pg_search

/// Benches of 10 samples, each measured for 3 s after a 1 s warm-up.
macro_rules! bench {
    ($($(#[$doc:meta])* fn $name:ident($b:ident) $body:block)*) => {$(
        $(#[$doc])*
        #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
        fn $name($b: &mut Bencher) $body
    )*};
}

mod bulk;
mod drive;
mod folder;
mod groups;
mod rbac;
mod recall;
mod rls;
mod topk;
mod udf;

use crate::model::RoleFlags;
use casbin::{CoreApi, DefaultModel, Enforcer, MgmtApi, StringAdapter};
use itertools::Itertools;
use pgrx::prelude::*;
use pgrx::spi::{OwnedPreparedStatement, PreparedStatement};
use pgrx_bench::{BatchSize, Bencher, black_box};

fn prepare(query: &str, args: &[PgOid]) -> OwnedPreparedStatement {
    Spi::connect(|client| client.prepare(query, args).map(PreparedStatement::keep)).unwrap()
}
