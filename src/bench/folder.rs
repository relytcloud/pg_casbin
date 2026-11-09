//! Listing a big folder with a matcher that reads the object inside a disjunction, where few or
//! all of its entries are visible, and checking a batch of its entries.

use pgrx::prelude::*;

#[pg_schema]
mod benches {
    use super::super::*;

    /// A folder-tree model whose matcher reads the object inside a disjunction: a grant on the item
    /// itself (keyMatch), on a folder above it (g2), or, for a file, on its folder (r.parent), so
    /// that files need no g2 links.
    const FOLDER: &str = "
[request_definition]
r = sub, dom, obj, act, parent
[policy_definition]
p = sub, dom, obj, act, eft, priority
[role_definition]
g = _, _, _
g2 = _, _, _
g3 = _, _
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = r.dom == p.dom && g(r.sub, p.sub, r.dom) && g3(r.act, p.act) && (keyMatch(r.obj, p.obj) || g2(r.obj, p.obj, r.dom) || (r.parent != \"\" && g2(r.parent, p.obj, r.dom)))
";

    /// Folder `big` under n0 holds `files` files and 100 folders. Group `members` may read n0, so
    /// everything; u2 is a member. u1 is in 10 groups holding `grants` grants on other nodes, and
    /// may read 60 of the files and 5 of the folders.
    fn folder(files: u64, grants: u64) {
        Spi::run(&format!(
            "select pgcasbin.create_model($m${FOLDER}$m$, 'folder', max_hierarchy_level => 64);
             insert into pgcasbin.rule_folder__g3 (member, role) values ('read', 'viewer');
             insert into pgcasbin.rule_folder__g (member, role, dom)
               select 'u1', 'g' || j, 'd' from generate_series(0, 9) j
               union all select 'u2', 'members', 'd';
             create temp table entry (id text primary key, parent text, is_dir bool);
             insert into entry select 'n' || k, case when k > 0 then 'n' || (k - 1) / 10 end, true
               from generate_series(0, 9999) k;
             insert into entry values ('big', 'n0', true);
             insert into entry select 'd' || k, 'big', true from generate_series(0, 99) k;
             insert into entry select 'f' || k, 'big', false from generate_series(0, {files} - 1) k;
             insert into pgcasbin.rule_folder__g2 (member, role, dom)
               select id, parent, 'd' from entry where is_dir and parent is not null;
             insert into pgcasbin.rule_folder__p (sub, dom, obj, act, eft, priority)
               select 'members', 'd', 'n0', 'viewer', 'allow', '10'
               union all
               select 'g' || k % 10, 'd', 'n' || (1 + k * 9973 % 9999), 'viewer', 'allow', '10'
               from generate_series(0, {grants} - 1) k
               union all
               select 'u1', 'd', 'f' || k * ({files} / 60), 'viewer', 'allow', '10'
               from generate_series(0, 59) k
               union all
               select 'u1', 'd', 'd' || k * 20, 'viewer', 'allow', '10' from generate_series(0, 4) k;
             create index on entry (parent, id);
             analyze entry;
             analyze pgcasbin.rule_folder__p, pgcasbin.rule_folder__g, pgcasbin.rule_folder__g2;
             analyze pgcasbin._role_closure_folder__g, pgcasbin._role_closure_folder__g2;"
        ))
        .unwrap();
    }

    /// The first page of 50 entries of folder `big` that `sub` may read, as an application lists
    /// it: folders, which inherit through g2, and files, which inherit from the folder they are
    /// in, each in its own branch so that the folder is a known request field.
    fn folder_list(b: &mut Bencher, files: u64, sub: &str, candidate_limit: u32) {
        folder(files, 1000);
        Spi::run(&format!(
            "set local pgcasbin.candidate_limit = {candidate_limit}"
        ))
        .unwrap();
        let stmt = prepare(
            "select count(*) from (
               select id from (
                 (select e.id from entry e
                   where e.parent = $2 and e.is_dir
                     and pgcasbin.enforce(array[$1, 'd', e.id, 'read', ''], 'folder')
                   order by e.id limit 50)
                 union all
                 (select e.id from entry e
                   where e.parent = $2 and not e.is_dir
                     and pgcasbin.enforce(array[$1, 'd', e.id, 'read', $2], 'folder')
                   order by e.id limit 50)
               ) u order by id limit 50
             ) page",
            &[PgOid::from(pg_sys::TEXTOID), PgOid::from(pg_sys::TEXTOID)],
        );
        let args = [sub.into(), "big".into()];
        b.iter(move || {
            let n =
                Spi::connect(|client| client.select(&stmt, None, &args)?.first().get_one::<i64>());
            assert_eq!(n.unwrap(), Some(50));
        });
    }

    bench! {
        /// u1 may read 65 of the entries of `big`, but about 3700 nodes in all, more than the
        /// default pgcasbin.candidate_limit.
        fn drive_folder_list_few_visible(b) {
            folder_list(b, 10_000, "u1", 1000);
        }

        /// As above, listing up to 10000 candidates.
        fn drive_folder_list_few_visible_limit_10k(b) {
            folder_list(b, 10_000, "u1", 10_000);
        }

        /// u2 may read every entry of `big`.
        fn drive_folder_list_all_visible(b) {
            folder_list(b, 10_000, "u2", 1000);
        }

        /// Checks 100 entries of `big` for u1 by id, as a batch check does: the folder is a request
        /// field read per row, so each entry is checked on its own.
        fn drive_folder_batch_100(b) {
            folder(10_000, 1000);
            let stmt = prepare(
                "select count(*) filter (where allowed) from (
                   select pgcasbin.enforce(array[$1, 'd', e.id, 'read',
                            case when e.is_dir then '' else e.parent end], 'folder') allowed
                   from entry e where e.id = any($2)
                 ) checks",
                &[
                    PgOid::from(pg_sys::TEXTOID),
                    PgOid::from(pg_sys::TEXTARRAYOID),
                ],
            );
            let ids: Vec<String> = (0..90)
                .map(|k| format!("f{}", k * 111))
                .chain((0..10).map(|k| format!("d{}", k * 10)))
                .collect();
            let args = ["u1".into(), ids.into()];
            b.iter(move || {
                let n =
                    Spi::connect(|client| client.select(&stmt, None, &args)?.first().get_one::<i64>());
                assert!(n.unwrap().is_some());
            });
        }
    }
}
