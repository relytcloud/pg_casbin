//! A file-tree ACL (g2 links each node to its parent): writes, permission bits, sparse listings
//! and bulk loads. `drives_*` spread the tree over 100 drives as domains of g2; `drive_tree_*`,
//! `drive_leafy_*`, `drive_deep_*` and `drive_deep_leafy_*` declare the folder links a tree, with
//! those hints; `deep_tree_*` run on 500 chains of 20 folders.

use pgrx::prelude::*;

#[pg_schema]
mod benches {
    use super::super::*;

    /// The drive ACL model: grants (p) name a node and a role, g2 links each node to its parent
    /// unless it stops inheritance, and g lists the actions each role implies.
    const DRIVE: &str = "
[request_definition]
r = sub, dom, obj, act, now
[policy_definition]
p = sub, dom, obj, act, exp
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.dom == p.dom && g2(r.obj, p.obj) && g(p.act, r.act) && (p.exp == \"\" || r.now < p.exp)
";

    const NOW: &str = "2026-11-02T00:00:00Z";

    /// The drive model, its folder links (g2) declared with `links`.
    fn drive_conf(links: RoleFlags) -> String {
        DRIVE.replace(
            "g2 = _, _\n",
            &format!(
                "g2 = _, _\n{directives}",
                directives = links.directive_lines()
            ),
        )
    }

    /// Actions each role implies, as (member, role) values.
    const ACTION_LINKS: &str = "('viewer', 'read'), ('editor', 'viewer'), ('editor', 'update'),
        ('editor', 'create'), ('editor', 'delete'), ('manager', 'editor'), ('manager', 'manage')";

    /// A drive of `nodes` nodes, n(k) a child of n((k - 1) / 10), where tenant may read
    /// everything, plus `homes` 20000 home directories (no g2 link) with one manager each.
    /// u1 may read 20 of them and holds `grants` more grants on tree nodes.
    /// `inode(id, parent)` lists the nodes for directory listings. `links` declares the folder
    /// links.
    fn drive(nodes: u64, grants: u64, links: RoleFlags) {
        Spi::run(&format!(
            "select pgcasbin.create_model($m${conf}$m$, 'drive', max_hierarchy_level => 64);
             insert into pgcasbin.rule_drive__g (member, role) values {ACTION_LINKS};
             insert into pgcasbin.rule_drive__g2 (member, role)
               select 'n' || k, 'n' || (k - 1) / 10 from generate_series(1, {nodes} - 1) k;
             insert into pgcasbin.rule_drive__p (sub, dom, obj, act)
               select 'tenant', 'd', 'n0', 'viewer'
               union all
               select 'u' || (j + 100), 'd', 'home' || j, 'manager' from generate_series(0, 19999) j
               union all
               select 'u1', 'd', 'home' || j * 1000, 'viewer' from generate_series(0, 19) j
               union all
               select 'u1', 'd', 'n' || k * ({nodes} / {grants}), 'editor'
               from generate_series(0, {grants} - 1) k;
             create temp table inode (id text primary key, parent text);
             insert into inode select 'n' || k, case when k > 0 then 'n' || (k - 1) / 10 end
             from generate_series(0, {nodes} - 1) k;
             insert into inode values ('homes', 'n0');
             insert into inode select 'home' || j, 'homes' from generate_series(0, 19999) j;
             create index on inode (parent);
             analyze inode;
             analyze pgcasbin.rule_drive__p, pgcasbin.rule_drive__g, pgcasbin.rule_drive__g2;
             analyze pgcasbin._role_closure_drive__g, pgcasbin._role_closure_drive__g2;",
            conf = drive_conf(links)
        ))
        .unwrap();
    }

    /// Runs `write_stmt` on a drive of `nodes` nodes with the `i`th iteration's text arguments.
    fn drive_write(
        b: &mut Bencher,
        nodes: u64,
        links: RoleFlags,
        write_stmt: &'static str,
        args: fn(u64, u64) -> Vec<Vec<String>>,
    ) {
        drive(nodes, 44, links);
        write_loop(b, nodes, write_stmt, args);
    }

    /// Runs `write_stmt` with the `i`th iteration's text arguments, expecting it to return one row.
    fn write_loop(
        b: &mut Bencher,
        nodes: u64,
        write_stmt: &'static str,
        args: fn(u64, u64) -> Vec<Vec<String>>,
    ) {
        let n = args(0, nodes).len();
        let stmt = prepare(write_stmt, &vec![PgOid::from(pg_sys::TEXTARRAYOID); n]);
        let mut i = 0;
        b.iter(move || {
            i += 1;
            let args: Vec<_> = args(i, nodes).into_iter().map(Into::into).collect();
            let done =
                Spi::connect_mut(|client| client.update(&stmt, None, &args).map(|t| t.len()));
            assert_eq!(done.unwrap(), 1);
        });
    }

    fn texts(values: &[&str]) -> Vec<String> {
        values.iter().map(ToString::to_string).collect()
    }

    /// A new file under node n(i % nodes).
    fn drive_add_file(b: &mut Bencher, nodes: u64, links: RoleFlags) {
        drive_write(
            b,
            nodes,
            links,
            "insert into pgcasbin.rule_drive__g2 (member, role) values ($1[1], $1[2]) returning 1",
            |i, nodes| {
                vec![texts(&[
                    &format!("f{i}"),
                    &format!("n{node}", node = i % nodes),
                ])]
            },
        );
    }

    /// Moves one of the 100 directories n11..n110 (a 1/100 of the tree each) to the next of the
    /// top directories n1..n10. Rotating through them keeps the dead closure rows the uncommitted
    /// moves leave behind spread over many keys.
    fn drive_move_dir(b: &mut Bencher, nodes: u64, links: RoleFlags) {
        drive_write(
            b,
            nodes,
            links,
            "update pgcasbin.rule_drive__g2 set role = $2[2] where (member, role) = ($1[1], $1[2]) returning 1",
            |i, _| {
                let (dir, moves) = (11 + (i - 1) % 100, (i - 1) / 100);
                let parent = |m: u64| 1 + ((dir - 1) / 10 - 1 + m) % 10;
                let (from, to) = (parent(moves), parent(moves + 1));
                vec![
                    texts(&[&format!("n{dir}"), &format!("n{from}")]),
                    texts(&[&format!("n{dir}"), &format!("n{to}")]),
                ]
            },
        );
    }

    /// A new viewer grant on node n(i % nodes).
    fn drive_add_grant(b: &mut Bencher, nodes: u64) {
        drive_write(
            b,
            nodes,
            RoleFlags::empty(),
            "insert into pgcasbin.rule_drive__p (sub, dom, obj, act, exp)
             values ($1[1], $1[2], $1[3], $1[4], $1[5]) returning 1",
            |i, nodes| {
                vec![texts(&[
                    &format!("u{i}x"),
                    "d",
                    &format!("n{node}", node = i % nodes),
                    "viewer",
                    "",
                ])]
            },
        );
    }

    /// Lists the 100 first of the 20000 home directories under `homes` that u1 (with
    /// `grants` grants elsewhere) or tenant may read; 20 are readable.
    fn drive_sparse_list(b: &mut Bencher, grants: u64, links: RoleFlags) {
        drive(10_000, grants, links);
        let stmt = prepare(
            &format!(
                "select count(*) from (
                   select i.id from inode i
                   where i.parent = 'homes' and exists (
                     select 1 from unnest(array['u1', 'tenant']) s
                     where pgcasbin.enforce(array[s, 'd', i.id, 'read', '{NOW}'], 'drive')
                   )
                   order by i.id limit 100
                 ) visible"
            ),
            &[],
        );
        b.iter(move || {
            let n =
                Spi::connect(|client| client.select(&stmt, None, &[])?.first().get_one::<i64>());
            assert_eq!(n.unwrap(), Some(20));
        });
    }

    /// Moves one of the top directories n1..n9 (a ninth of the tree each) under the next one and
    /// back, rotating through them as drive_move_dir does.
    fn drive_move_big_dir(b: &mut Bencher, nodes: u64, links: RoleFlags) {
        drive_write(
            b,
            nodes,
            links,
            "update pgcasbin.rule_drive__g2 set role = $2[2] where (member, role) = ($1[1], $1[2]) returning 1",
            |i, _| {
                let dir = 1 + (i - 1) / 2 % 9;
                let (dir, next) = (format!("n{dir}"), format!("n{next}", next = dir % 9 + 1));
                let (from, to) = if i % 2 == 1 {
                    ("n0", next.as_str())
                } else {
                    (next.as_str(), "n0")
                };
                vec![texts(&[&dir, from]), texts(&[&dir, to])]
            },
        );
    }

    /// Stops and restores, alternately, inheritance of one of n11..n110 (a 1/100 of the tree each)
    /// from its parent, rotating through them as drive_move_dir does.
    fn drive_stop_restore_inheritance(b: &mut Bencher, nodes: u64, links: RoleFlags) {
        drive(nodes, 44, links);
        let link = PgOid::from(pg_sys::TEXTARRAYOID);
        let stop = prepare(
            "delete from pgcasbin.rule_drive__g2 where (member, role) = ($1[1], $1[2]) returning 1",
            &[link],
        );
        let restore = prepare(
            "insert into pgcasbin.rule_drive__g2 (member, role) values ($1[1], $1[2]) returning 1",
            &[link],
        );
        let mut i = 0;
        b.iter(move || {
            i += 1;
            let dir = 11 + (i - 1) / 2 % 100;
            let stmt = if i % 2 == 1 { &stop } else { &restore };
            let parent = (dir - 1) / 10;
            let args = [texts(&[&format!("n{dir}"), &format!("n{parent}")]).into()];
            let done = Spi::connect_mut(|client| client.update(stmt, None, &args).map(|t| t.len()));
            assert_eq!(done.unwrap(), 1);
        });
    }

    /// The five permission bits (read 1, update 2, create 4, delete 8, manage 16) of node
    /// n(i % nodes) for u1 or tenant, planned on every call as an application sends it.
    fn drive_stat_bits(b: &mut Bencher, nodes: u64, links: RoleFlags) {
        drive(nodes, 44, links);
        let mut i = 0;
        b.iter(move || {
            i += 1;
            let node = format!("n{}", i % nodes);
            let bits = ["read", "update", "create", "delete", "manage"]
                .iter()
                .enumerate()
                .map(|(bit, act)| {
                    format!(
                        "(case when exists (select 1 from unnest(array['u1', 'tenant']) s \
                         where pgcasbin.enforce(array[s, 'd', '{node}', '{act}', '{NOW}'], 'drive')) \
                         then {value} else 0 end)",
                        value = 1 << bit
                    )
                }).join(" | ");
            Spi::get_one::<i32>(&format!("select {bits}")).unwrap()
        });
    }

    /// Links of a 20-level tree: 20 nodes under root, then 1056 per level, each under a
    /// pseudo-random node of the level above; ids are 33-character hashes.
    const TREE_LINKS_TABLE_STMT: &str = "
        create temp table tree_links as
        with recursive level(depth, width) as (
          select 1, 20 union all select depth + 1, 1056 from level where depth < 19
        )
        select 'n' || md5(depth || ':' || k) as child,
          case when depth = 1 then 'root'
          else 'n' || md5((depth - 1) || ':' || (k * 7919 % (case when depth = 2 then 20 else 1056 end)))
          end as parent,
          depth
        from level, generate_series(0, width - 1) k";

    /// Adds the first `count` links of the tree, by depth, to a new model in statements of `batch`
    /// links, all in one transaction, as when a model is loaded from existing data: its tables
    /// have no statistics yet.
    fn drive_bulk_load(b: &mut Bencher, count: u64, batch: u64, links: RoleFlags) {
        let conf = drive_conf(links);
        Spi::run(TREE_LINKS_TABLE_STMT).unwrap();
        let mut i = 0;
        b.iter_batched(
            move || {
                i += 1;
                let model = format!("bulk{i}");
                Spi::run(&format!(
                    "select pgcasbin.create_model($m${conf}$m$, '{model}', max_hierarchy_level => 20)"
                ))
                .unwrap();
                model
            },
            move |model| {
                for offset in (0..count).step_by(batch as usize) {
                    Spi::run(&format!(
                        "insert into pgcasbin.rule_{model}__g2 (member, role)
                         select child, parent from tree_links order by depth, child
                         limit {limit} offset {offset}",
                        limit = batch.min(count - offset)
                    ))
                    .unwrap()
                }
            },
            BatchSize::PerIteration,
        );
    }

    /// The drive model with domains: g2 links nodes within a drive, its domain.
    fn drives_conf() -> String {
        DRIVE
            .replace("g2 = _, _\n", "g2 = _, _, _\n")
            .replace("g2(r.obj, p.obj)", "g2(r.obj, p.obj, r.dom)")
    }

    /// Drives d0..d99 in one model, each a tree of `per_drive` nodes named as in `drive`: the same
    /// names in every drive, told apart by the domain.
    const DRIVE_COUNT: u64 = 100;

    fn drives(per_drive: u64) {
        Spi::run(&format!(
            "select pgcasbin.create_model($m${conf}$m$, 'drive', max_hierarchy_level => 64);
             insert into pgcasbin.rule_drive__g (member, role) values {ACTION_LINKS};
             insert into pgcasbin.rule_drive__g2 (member, role, dom)
               select 'n' || k, 'n' || (k - 1) / 10, 'd' || j
               from generate_series(0, {DRIVE_COUNT} - 1) j, generate_series(1, {per_drive} - 1) k;
             insert into pgcasbin.rule_drive__p (sub, dom, obj, act)
               select 'tenant', 'd' || j, 'n0', 'viewer' from generate_series(0, {DRIVE_COUNT} - 1) j;
             analyze pgcasbin.rule_drive__p, pgcasbin.rule_drive__g, pgcasbin.rule_drive__g2;
             analyze pgcasbin._role_closure_drive__g, pgcasbin._role_closure_drive__g2;",
            conf = drives_conf()
        ))
        .unwrap();
    }

    /// A new file under node n(i % per_drive) of drive d(i % 100).
    fn drives_add_file(b: &mut Bencher, per_drive: u64) {
        drives(per_drive);
        write_loop(
            b,
            per_drive,
            "insert into pgcasbin.rule_drive__g2 (member, role, dom) values ($1[1], $1[2], $1[3]) returning 1",
            |i, per_drive| {
                let (node, drive) = (i % per_drive, i % DRIVE_COUNT);
                vec![texts(&[
                    &format!("f{i}"),
                    &format!("n{node}"),
                    &format!("d{drive}"),
                ])]
            },
        );
    }

    /// Moves one of n11..n99 of a drive to the next of n1..n9, rotating through the drives and
    /// then the directories, as drive_move_dir does.
    fn drives_move_dir(b: &mut Bencher, per_drive: u64) {
        drives(per_drive);
        write_loop(
            b,
            per_drive,
            "update pgcasbin.rule_drive__g2 set role = $2[2]
             where (member, role, dom) = ($1[1], $1[2], $1[3]) returning 1",
            |i, _| {
                let t = i - 1;
                let (drive, dir, moves) = (
                    t % DRIVE_COUNT,
                    11 + t / DRIVE_COUNT % 89,
                    t / (DRIVE_COUNT * 89),
                );
                let parent = |m: u64| 1 + ((dir - 1) / 10 - 1 + m) % 9;
                let (dir, drive) = (format!("n{dir}"), format!("d{drive}"));
                let (from, to) = (parent(moves), parent(moves + 1));
                vec![
                    texts(&[&dir, &format!("n{from}"), &drive]),
                    texts(&[&dir, &format!("n{to}"), &drive]),
                ]
            },
        );
    }

    macro_rules! drive_writes {
        ($($nodes:literal => $cell:ident;)*) => { pastey::paste! {$(
            bench! {
                fn [<drive_add_file $cell>](b) {
                    drive_add_file(b, $nodes, RoleFlags::empty());
                }

                fn [<drive_move_dir $cell>](b) {
                    drive_move_dir(b, $nodes, RoleFlags::empty());
                }

                fn [<drive_add_grant $cell>](b) {
                    drive_add_grant(b, $nodes);
                }
            }
        )*}};
    }

    drive_writes! {
        1_000 => _1k_nodes;
        10_000 => _10k_nodes;
    }

    bench! {
        fn drive_move_big_dir_10k_nodes(b) {
            drive_move_big_dir(b, 10_000, RoleFlags::empty());
        }

        fn drive_stop_restore_inheritance_10k_nodes(b) {
            drive_stop_restore_inheritance(b, 10_000, RoleFlags::empty());
        }

        fn drive_stat_bits_10k_nodes(b) {
            drive_stat_bits(b, 10_000, RoleFlags::empty());
        }

        fn drives_add_file_100x100_nodes(b) {
            drives_add_file(b, 100);
        }

        fn drives_move_dir_100x100_nodes(b) {
            drives_move_dir(b, 100);
        }

        fn drive_bulk_load_2k_links(b) {
            drive_bulk_load(b, 2_000, 2_000, RoleFlags::empty());
        }

        fn drive_bulk_load_8k_links(b) {
            drive_bulk_load(b, 8_000, 8_000, RoleFlags::empty());
        }

        fn drive_bulk_load_8k_links_batched(b) {
            drive_bulk_load(b, 8_000, 2_000, RoleFlags::empty());
        }

        // The writes above on folder links declared a tree, and then also hinted leafy: most
        // nodes are leaves, so the closure keeps rows of the 1000 folders with children only.

        fn drive_tree_add_file_10k_nodes(b) {
            drive_add_file(b, 10_000, RoleFlags::TREE);
        }

        fn drive_tree_move_dir_10k_nodes(b) {
            drive_move_dir(b, 10_000, RoleFlags::TREE);
        }

        fn drive_tree_move_big_dir_10k_nodes(b) {
            drive_move_big_dir(b, 10_000, RoleFlags::TREE);
        }

        fn drive_tree_stop_restore_10k_nodes(b) {
            drive_stop_restore_inheritance(b, 10_000, RoleFlags::TREE);
        }

        fn drive_tree_bulk_load_8k_links(b) {
            drive_bulk_load(b, 8_000, 8_000, RoleFlags::TREE);
        }

        fn drive_tree_bulk_load_8k_batched(b) {
            drive_bulk_load(b, 8_000, 2_000, RoleFlags::TREE);
        }

        fn drive_leafy_add_file_10k_nodes(b) {
            drive_add_file(b, 10_000, RoleFlags::TREE.union(RoleFlags::LEAFY));
        }

        fn drive_leafy_move_dir_10k_nodes(b) {
            drive_move_dir(b, 10_000, RoleFlags::TREE.union(RoleFlags::LEAFY));
        }

        fn drive_leafy_move_big_dir_10k_nodes(b) {
            drive_move_big_dir(b, 10_000, RoleFlags::TREE.union(RoleFlags::LEAFY));
        }

        fn drive_leafy_stop_restore_10k_nodes(b) {
            drive_stop_restore_inheritance(b, 10_000, RoleFlags::TREE.union(RoleFlags::LEAFY));
        }

        fn drive_leafy_bulk_load_8k_links(b) {
            drive_bulk_load(b, 8_000, 8_000, RoleFlags::TREE.union(RoleFlags::LEAFY));
        }

        fn drive_leafy_stat_bits_10k_nodes(b) {
            drive_stat_bits(b, 10_000, RoleFlags::TREE.union(RoleFlags::LEAFY));
        }

        fn drive_leafy_sparse_list_44_grants(b) {
            drive_sparse_list(b, 44, RoleFlags::TREE.union(RoleFlags::LEAFY));
        }
    }

    // The same on folder trees hinted deep, which keep a path per node, and leafy and deep, a path
    // per folder with children.
    macro_rules! drive_deep {
        ($($links:expr => $prefix:ident;)*) => { pastey::paste! {$(
            bench! {
                fn [<$prefix _add_file_10k_nodes>](b) {
                    drive_add_file(b, 10_000, $links);
                }

                fn [<$prefix _move_dir_10k_nodes>](b) {
                    drive_move_dir(b, 10_000, $links);
                }

                fn [<$prefix _move_big_dir_10k_nodes>](b) {
                    drive_move_big_dir(b, 10_000, $links);
                }

                fn [<$prefix _stop_restore_10k_nodes>](b) {
                    drive_stop_restore_inheritance(b, 10_000, $links);
                }

                fn [<$prefix _bulk_load_8k_links>](b) {
                    drive_bulk_load(b, 8_000, 8_000, $links);
                }

                fn [<$prefix _stat_bits_10k_nodes>](b) {
                    drive_stat_bits(b, 10_000, $links);
                }

                fn [<$prefix _sparse_list_44_grants>](b) {
                    drive_sparse_list(b, 44, $links);
                }
            }
        )*}};
    }

    drive_deep! {
        RoleFlags::TREE.union(RoleFlags::DEEP) => drive_deep;
        RoleFlags::all() => drive_deep_leafy;
    }

    /// Links of a deep and narrow folder tree: 20 levels of 500 folders, d<level>_<k>, each the only
    /// folder under a pseudo-random one of the level above (k * 7919 % 500 permutes the level), the
    /// first level under root: 500 interleaved chains of 20, whose only leaves are the last level.
    const DEEP_TREE_LINKS_QUERY: &str = "
        select 'd' || level || '_' || k as member,
          case when level = 1 then 'root' else 'd' || (level - 1) || '_' || (k * 7919 % 500) end as role
        from generate_series(1, 20) level, generate_series(0, 499) k";

    /// The drive model over the 20-level tree, its folder links declared as `links`, where tenant
    /// may read everything.
    fn deep_drive(links: RoleFlags) {
        Spi::run(&format!(
            "select pgcasbin.create_model($m${conf}$m$, 'drive', max_hierarchy_level => 64);
             insert into pgcasbin.rule_drive__g (member, role) values ('viewer', 'read');
             insert into pgcasbin.rule_drive__g2 (member, role) {DEEP_TREE_LINKS_QUERY};
             insert into pgcasbin.rule_drive__p (sub, dom, obj, act) values ('tenant', 'd', 'root', 'viewer');
             analyze pgcasbin.rule_drive__p, pgcasbin.rule_drive__g, pgcasbin.rule_drive__g2;",
            conf = drive_conf(links)
        ))
        .unwrap();
    }

    /// A new file under folder d20_(i % 500), at the bottom.
    fn deep_add_file(b: &mut Bencher, links: RoleFlags) {
        deep_drive(links);
        write_loop(
            b,
            500,
            "insert into pgcasbin.rule_drive__g2 (member, role) values ($1[1], $1[2]) returning 1",
            |i, _| vec![texts(&[&format!("f{i}"), &format!("d20_{k}", k = i % 500)])],
        );
    }

    /// Moves folder d5_k, with the folders below it, from its level-4 folder to the next one and
    /// back, rotating through k.
    fn deep_move_dir(b: &mut Bencher, links: RoleFlags) {
        deep_drive(links);
        write_loop(
            b,
            500,
            "update pgcasbin.rule_drive__g2 set role = $1[2] where member = $1[1] returning 1",
            |i, _| {
                let k = (i - 1) / 2 % 500;
                let home = k * 7919 % 500;
                let parent = if i % 2 == 1 { (home + 1) % 500 } else { home };
                vec![texts(&[&format!("d5_{k}"), &format!("d4_{parent}")])]
            },
        );
    }

    /// Whether tenant may read folder d20_(i % 500), planned on every call.
    fn deep_check(b: &mut Bencher, links: RoleFlags) {
        deep_drive(links);
        let mut i = 0;
        b.iter(move || {
            i += 1;
            Spi::get_one::<bool>(&format!(
                "select pgcasbin.enforce(array['tenant', 'd', 'd20_{k}', 'read', '{NOW}'], 'drive')",
                k = i % 500
            ))
            .unwrap()
        });
    }

    /// Loads the 10000 links of the 20-level tree into a new model in one statement.
    fn deep_load(b: &mut Bencher, links: RoleFlags) {
        let conf = drive_conf(links);
        let mut i = 0;
        b.iter_batched(
            move || {
                i += 1;
                let model = format!("deep{i}");
                Spi::run(&format!(
                    "select pgcasbin.create_model($m${conf}$m$, '{model}', max_hierarchy_level => 64)"
                ))
                .unwrap();
                model
            },
            |model| {
                Spi::run(&format!(
                    "insert into pgcasbin.rule_{model}__g2 (member, role) {DEEP_TREE_LINKS_QUERY}"
                ))
                .unwrap()
            },
            BatchSize::PerIteration,
        );
    }

    macro_rules! deep_tree {
        ($($links:expr => $prefix:ident;)*) => { pastey::paste! {$(
            bench! {
                fn [<$prefix _add_file>](b) {
                    deep_add_file(b, $links);
                }

                fn [<$prefix _move_dir>](b) {
                    deep_move_dir(b, $links);
                }

                fn [<$prefix _check>](b) {
                    deep_check(b, $links);
                }

                fn [<$prefix _load>](b) {
                    deep_load(b, $links);
                }
            }
        )*}};
    }

    // The 20-level tree with each declaration of its folder links.
    deep_tree! {
        RoleFlags::TREE => deep_tree_tree;
        RoleFlags::TREE.union(RoleFlags::LEAFY) => deep_tree_leafy;
        RoleFlags::TREE.union(RoleFlags::DEEP) => deep_tree_deep;
        RoleFlags::all() => deep_tree_leafy_deep;
    }

    bench! {
        fn drive_sparse_list_44_grants(b) {
            drive_sparse_list(b, 44, RoleFlags::empty());
        }

        fn drive_sparse_list_1044_grants(b) {
            drive_sparse_list(b, 1044, RoleFlags::empty());
        }
    }
}
