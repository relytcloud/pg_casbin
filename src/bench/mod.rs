//! `cargo pgrx bench`: pg_casbin against casbin-rs over a [#rules, #roles] matrix, for enforce and
//! for adding a rule (`add_policy`), a user to a role (`add_member`) and a parent to a role
//! (`add_inherit`), which pg_casbin inserts into the rule tables. Each write adds a new rule; casbin-rs only updates its in-memory model.
//!
//! Rule i grants role r(i % roles) read on object o(i); roles form a 4-ary hierarchy and each of
//! USERS users has one role. Both engines answer the same requests: half for an object of the
//! user's role, half for a random object. pg_casbin runs prepared statements (enforce is inlined
//! by the planner hook).
//!
//! The `drive_*` benches time a file-tree ACL (g2 links each node to its parent): adding a file,
//! moving a small and a big directory, stopping and restoring inheritance, adding a grant, the
//! permission bits of one node, listing a directory where few children are visible, and loading a
//! 20-level tree into a new model in one statement. The `drives_*` benches do the same writes on
//! 100 drives in one model, as domains of g2. The `drive_tree_*` benches do the writes on folder
//! links declared a tree.
//! The `drive_folder_list_*` benches list a page of a big folder with a matcher that reads the
//! object inside a disjunction, where few or all of its entries are visible.
//!
//! The `drive_leafy_*`, `drive_deep_*` and `drive_deep_leafy_*` benches hint the folder tree leafy,
//! deep, or both, and the `groups_*` benches compare users
//! in a DAG of groups, plain and hinted leafy: adding a member, a check, a listing and a load.
//!
//! The `deep_tree_*` benches do writes, a check and a load on a deep and narrow folder tree, 500
//! chains of 20 folders, with each
//! declaration of its links: tree, leafy, deep, and leafy and deep.
//!
//! The `topk_*` benches time a top-k search filtered by enforce at 50%, 10%, 1% and 0.1% of
//! the items readable.
//!
//! Compare fitting in memory with spilling out of shared_buffers:
//!
//!     cargo pgrx bench --group-name memory --postgresql-conf shared_buffers=4GB
//!     cargo pgrx bench --group-name disk --postgresql-conf shared_buffers=8MB

mod bulk;
mod drive;
mod groups;
mod rbac;
mod topk;

use casbin::{CoreApi, DefaultModel, Enforcer, MgmtApi, StringAdapter};
use itertools::Itertools;
use pgrx::prelude::*;
use pgrx::spi::{OwnedPreparedStatement, PreparedStatement};
use pgrx_bench::{BatchSize, Bencher, black_box};

fn prepare(sql: &str, args: &[PgOid]) -> OwnedPreparedStatement {
    Spi::connect(|client| client.prepare(sql, args).map(PreparedStatement::keep)).unwrap()
}
