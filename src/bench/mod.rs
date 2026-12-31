//! `cargo pgrx bench`: pg_casbin against casbin-go and casbin-rs, and pg_casbin alone on file
//! trees, groups, top-k searches, recall, row-level security, wrapper functions and bulk loads;
//! each file says what its benches time. .github/workflows/bench.yml runs them against the last
//! run's results.
//!
//! The casbin-rs benches (`rs_`) need a feature:
//!
//!     cargo pgrx bench pg17 rs_ --features bench_casbin_rs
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
use itertools::Itertools;
use pgrx::prelude::*;
use pgrx::spi::{OwnedPreparedStatement, PreparedStatement};
use pgrx_bench::{BatchSize, Bencher};

/// The model of `folder_docs`: grants on rows or on their folders (g2).
const FOLDER_DOCS: &str = "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act
";

/// Model `model` over temp table `table` of 10000 rows `{id_prefix}1`.. with a random score, in
/// 100 folders: each of `folder_readers` reads its range of folders, `row_reader` 10 rows, and
/// 2000 other users 5 folders each.
fn folder_docs(
    model: &str,
    table: &str,
    id_prefix: char,
    folder_readers: &[(&str, std::ops::RangeInclusive<u32>)],
    row_reader: &str,
) {
    let folder_grants = folder_readers
        .iter()
        .map(|(sub, folders)| {
            format!(
                "select '{sub}', 'f' || f, 'read' from generate_series({first}, {last}) f union all",
                first = folders.start(),
                last = folders.end()
            )
        })
        .join(" ");
    Spi::run(&format!(
        "select pgcasbin.create_model($m${FOLDER_DOCS}$m$, '{model}');
         select setseed(0.5);
         create temp table {table} (id text primary key, folder int, score float8);
         insert into {table} select '{id_prefix}' || i, i % 100, random() from generate_series(1, 10000) i;
         create index on {table} (score);
         insert into pgcasbin.rule_{model}__g2 (member, role) select id, 'f' || folder from {table};
         insert into pgcasbin.rule_{model}__p (sub, obj, act)
           {folder_grants}
           select 'o' || u, 'f' || (u * 7 + j * 13) % 100, 'read'
           from generate_series(1, 2000) u, generate_series(1, 5) j union all
           select '{row_reader}', '{id_prefix}' || i, 'read' from generate_series(1001, 1010) i;
         analyze {table};
         analyze pgcasbin.rule_{model}__p, pgcasbin.rule_{model}__g2;
         analyze pgcasbin._role_closure_{model}__g, pgcasbin._role_closure_{model}__g2;"
    ))
    .unwrap();
}

fn prepare(query: &str, args: &[PgOid]) -> OwnedPreparedStatement {
    Spi::connect(|client| client.prepare(query, args).map(PreparedStatement::keep)).unwrap()
}
