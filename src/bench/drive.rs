//! A file-tree ACL (g2 links each node to its parent): writes, permission bits, sparse listings and bulk loads; `drives_*` spread the tree over 100 drives as domains of g2.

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

    /// How the drive model declares its folder links.
    #[derive(Clone, Copy)]
    enum Links {
        Plain,
        /// `#[pg_casbin.constraints] tree`.
        Tree,
        /// A tree hinted `#[pg_casbin.hints] leafy`.
        LeafyTree,
        /// A tree hinted `deep`.
        DeepTree,
        /// A tree hinted `leafy, deep`.
        DeepLeafyTree,
    }

    fn drive_conf(links: Links) -> String {
        let directives = match links {
            Links::Plain => return DRIVE.to_owned(),
            Links::Tree => "#[pg_casbin.constraints] tree\n",
            Links::LeafyTree => "#[pg_casbin.constraints] tree\n#[pg_casbin.hints] leafy\n",
            Links::DeepTree => "#[pg_casbin.constraints] tree\n#[pg_casbin.hints] deep\n",
            Links::DeepLeafyTree => {
                "#[pg_casbin.constraints] tree\n#[pg_casbin.hints] leafy, deep\n"
            }
        };
        DRIVE.replace("g2 = _, _\n", &format!("g2 = _, _\n{directives}"))
    }

    /// A drive of `nodes` nodes, n(k) a child of n((k - 1) / 10), where tenant may read
    /// everything, plus `homes` 20000 home directories (no g2 link) with one manager each.
    /// u1 may read 20 of them and holds `grants` more grants on tree nodes.
    /// `inode(id, parent)` lists the nodes for directory listings. `links` declares the folder
    /// links.
    fn drive(nodes: u64, grants: u64, links: Links) {
        Spi::run(&format!(
            "select pgcasbin.create_model($m${conf}$m$, 'drive', max_hierarchy_level => 64);
             insert into pgcasbin.rule_drive__g (member, role) values
               ('viewer', 'read'), ('editor', 'viewer'), ('editor', 'update'),
               ('editor', 'create'), ('editor', 'delete'), ('manager', 'editor'),
               ('manager', 'manage');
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

    /// Runs `sql` on a drive of `nodes` nodes with the `i`th iteration's text arguments.
    fn drive_write(
        b: &mut Bencher,
        nodes: u64,
        links: Links,
        sql: &'static str,
        args: fn(u64, u64) -> Vec<Vec<String>>,
    ) {
        drive(nodes, 44, links);
        write_loop(b, nodes, sql, args);
    }

    /// Runs `sql` with the `i`th iteration's text arguments, expecting it to return one row.
    fn write_loop(
        b: &mut Bencher,
        nodes: u64,
        sql: &'static str,
        args: fn(u64, u64) -> Vec<Vec<String>>,
    ) {
        let n = args(0, nodes).len();
        let stmt = prepare(sql, &vec![PgOid::from(pg_sys::TEXTARRAYOID); n]);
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
    fn drive_add_file(b: &mut Bencher, nodes: u64, links: Links) {
        drive_write(
            b,
            nodes,
            links,
            "insert into pgcasbin.rule_drive__g2 (member, role) values ($1[1], $1[2]) returning 1",
            |i, nodes| vec![texts(&[&format!("f{i}"), &format!("n{}", i % nodes)])],
        );
    }

    /// Moves one of the 100 directories n11..n110 (a 1/100 of the tree each) to the next of the
    /// top directories n1..n10. Rotating through them keeps the dead closure rows the uncommitted
    /// moves leave behind spread over many keys.
    fn drive_move_dir(b: &mut Bencher, nodes: u64, links: Links) {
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
            Links::Plain,
            "insert into pgcasbin.rule_drive__p (sub, dom, obj, act, exp)
             values ($1[1], $1[2], $1[3], $1[4], $1[5]) returning 1",
            |i, nodes| {
                vec![texts(&[
                    &format!("u{i}x"),
                    "d",
                    &format!("n{}", i % nodes),
                    "viewer",
                    "",
                ])]
            },
        );
    }

    /// Lists the 100 first of the 20000 home directories under `homes` that u1 (with
    /// `grants` grants elsewhere) or tenant may read; 20 are readable.
    fn drive_sparse_list(b: &mut Bencher, grants: u64, links: Links) {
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
    fn drive_move_big_dir(b: &mut Bencher, nodes: u64, links: Links) {
        drive_write(
            b,
            nodes,
            links,
            "update pgcasbin.rule_drive__g2 set role = $2[2] where (member, role) = ($1[1], $1[2]) returning 1",
            |i, _| {
                let dir = 1 + (i - 1) / 2 % 9;
                let (dir, next) = (format!("n{dir}"), format!("n{}", dir % 9 + 1));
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
    fn drive_stop_restore_inheritance(b: &mut Bencher, nodes: u64, links: Links) {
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
            let args = [texts(&[&format!("n{dir}"), &format!("n{}", (dir - 1) / 10)]).into()];
            let done = Spi::connect_mut(|client| client.update(stmt, None, &args).map(|t| t.len()));
            assert_eq!(done.unwrap(), 1);
        });
    }

    /// The five permission bits (read 1, update 2, create 4, delete 8, manage 16) of node
    /// n(i % nodes) for u1 or tenant, planned on every call as an application sends it.
    fn drive_stat_bits(b: &mut Bencher, nodes: u64, links: Links) {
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
                         then {} else 0 end)",
                        1 << bit
                    )
                }).join(" | ");
            Spi::get_one::<i32>(&format!("select {bits}")).unwrap()
        });
    }

    /// Links of a 20-level tree: 20 nodes under root, then 1056 per level, each under a
    /// pseudo-random node of the level above; ids are 33-character hashes.
    const TREE_LINKS: &str = "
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
    fn drive_bulk_load(b: &mut Bencher, count: u64, batch: u64, links: Links) {
        let conf = drive_conf(links);
        Spi::run(TREE_LINKS).unwrap();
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
    const DRIVES: &str = "
[request_definition]
r = sub, dom, obj, act, now
[policy_definition]
p = sub, dom, obj, act, exp
[role_definition]
g = _, _
g2 = _, _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.dom == p.dom && g2(r.obj, p.obj, r.dom) && g(p.act, r.act) && (p.exp == \"\" || r.now < p.exp)
";

    /// Drives d0..d99 in one model, each a tree of `per_drive` nodes named as in `drive`: the same
    /// names in every drive, told apart by the domain.
    const DRIVE_COUNT: u64 = 100;

    fn drives(per_drive: u64) {
        Spi::run(&format!(
            "select pgcasbin.create_model($m${DRIVES}$m$, 'drive', max_hierarchy_level => 64);
             insert into pgcasbin.rule_drive__g (member, role) values
               ('viewer', 'read'), ('editor', 'viewer'), ('editor', 'update'),
               ('editor', 'create'), ('editor', 'delete'), ('manager', 'editor'),
               ('manager', 'manage');
             insert into pgcasbin.rule_drive__g2 (member, role, dom)
               select 'n' || k, 'n' || (k - 1) / 10, 'd' || j
               from generate_series(0, {DRIVE_COUNT} - 1) j, generate_series(1, {per_drive} - 1) k;
             insert into pgcasbin.rule_drive__p (sub, dom, obj, act)
               select 'tenant', 'd' || j, 'n0', 'viewer' from generate_series(0, {DRIVE_COUNT} - 1) j;
             analyze pgcasbin.rule_drive__p, pgcasbin.rule_drive__g, pgcasbin.rule_drive__g2;
             analyze pgcasbin._role_closure_drive__g, pgcasbin._role_closure_drive__g2;"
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
                vec![
                    texts(&[&dir, &format!("n{}", parent(moves)), &drive]),
                    texts(&[&dir, &format!("n{}", parent(moves + 1)), &drive]),
                ]
            },
        );
    }

    macro_rules! drive_writes {
        ($($nodes:literal => $cell:ident;)*) => { pastey::paste! {$(
            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<drive_add_file $cell>](b: &mut Bencher) {
                drive_add_file(b, $nodes, Links::Plain);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<drive_move_dir $cell>](b: &mut Bencher) {
                drive_move_dir(b, $nodes, Links::Plain);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<drive_add_grant $cell>](b: &mut Bencher) {
                drive_add_grant(b, $nodes);
            }
        )*}};
    }

    drive_writes! {
        1_000 => _1k_nodes;
        10_000 => _10k_nodes;
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_move_big_dir_10k_nodes(b: &mut Bencher) {
        drive_move_big_dir(b, 10_000, Links::Plain);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_stop_restore_inheritance_10k_nodes(b: &mut Bencher) {
        drive_stop_restore_inheritance(b, 10_000, Links::Plain);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_stat_bits_10k_nodes(b: &mut Bencher) {
        drive_stat_bits(b, 10_000, Links::Plain);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drives_add_file_100x100_nodes(b: &mut Bencher) {
        drives_add_file(b, 100);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drives_move_dir_100x100_nodes(b: &mut Bencher) {
        drives_move_dir(b, 100);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_bulk_load_2k_links(b: &mut Bencher) {
        drive_bulk_load(b, 2_000, 2_000, Links::Plain);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_bulk_load_8k_links(b: &mut Bencher) {
        drive_bulk_load(b, 8_000, 8_000, Links::Plain);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_bulk_load_8k_links_batched(b: &mut Bencher) {
        drive_bulk_load(b, 8_000, 2_000, Links::Plain);
    }

    // The writes above on folder links declared a tree, and then also hinted leafy: most nodes are
    // leaves, so the closure keeps rows of the 1000 folders with children only.

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_tree_add_file_10k_nodes(b: &mut Bencher) {
        drive_add_file(b, 10_000, Links::Tree);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_tree_move_dir_10k_nodes(b: &mut Bencher) {
        drive_move_dir(b, 10_000, Links::Tree);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_tree_move_big_dir_10k_nodes(b: &mut Bencher) {
        drive_move_big_dir(b, 10_000, Links::Tree);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_tree_stop_restore_10k_nodes(b: &mut Bencher) {
        drive_stop_restore_inheritance(b, 10_000, Links::Tree);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_tree_bulk_load_8k_links(b: &mut Bencher) {
        drive_bulk_load(b, 8_000, 8_000, Links::Tree);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_tree_bulk_load_8k_batched(b: &mut Bencher) {
        drive_bulk_load(b, 8_000, 2_000, Links::Tree);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_leafy_add_file_10k_nodes(b: &mut Bencher) {
        drive_add_file(b, 10_000, Links::LeafyTree);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_leafy_move_dir_10k_nodes(b: &mut Bencher) {
        drive_move_dir(b, 10_000, Links::LeafyTree);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_leafy_move_big_dir_10k_nodes(b: &mut Bencher) {
        drive_move_big_dir(b, 10_000, Links::LeafyTree);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_leafy_stop_restore_10k_nodes(b: &mut Bencher) {
        drive_stop_restore_inheritance(b, 10_000, Links::LeafyTree);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_leafy_bulk_load_8k_links(b: &mut Bencher) {
        drive_bulk_load(b, 8_000, 8_000, Links::LeafyTree);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_leafy_stat_bits_10k_nodes(b: &mut Bencher) {
        drive_stat_bits(b, 10_000, Links::LeafyTree);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_leafy_sparse_list_44_grants(b: &mut Bencher) {
        drive_sparse_list(b, 44, Links::LeafyTree);
    }

    // The same on folder trees hinted deep, which keep a path per node, and leafy and deep, a path
    // per folder with children.
    macro_rules! drive_deep {
        ($($links:ident => $prefix:ident;)*) => { pastey::paste! {$(
            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<$prefix _add_file_10k_nodes>](b: &mut Bencher) {
                drive_add_file(b, 10_000, Links::$links);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<$prefix _move_dir_10k_nodes>](b: &mut Bencher) {
                drive_move_dir(b, 10_000, Links::$links);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<$prefix _move_big_dir_10k_nodes>](b: &mut Bencher) {
                drive_move_big_dir(b, 10_000, Links::$links);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<$prefix _stop_restore_10k_nodes>](b: &mut Bencher) {
                drive_stop_restore_inheritance(b, 10_000, Links::$links);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<$prefix _bulk_load_8k_links>](b: &mut Bencher) {
                drive_bulk_load(b, 8_000, 8_000, Links::$links);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<$prefix _stat_bits_10k_nodes>](b: &mut Bencher) {
                drive_stat_bits(b, 10_000, Links::$links);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<$prefix _sparse_list_44_grants>](b: &mut Bencher) {
                drive_sparse_list(b, 44, Links::$links);
            }
        )*}};
    }

    drive_deep! {
        DeepTree => drive_deep;
        DeepLeafyTree => drive_deep_leafy;
    }

    /// Links of a deep and narrow folder tree: 20 levels of 500 folders, d<level>_<k>, each the only
    /// folder under a pseudo-random one of the level above (k * 7919 % 500 permutes the level), the
    /// first level under root: 500 interleaved chains of 20, whose only leaves are the last level.
    const DEEP_TREE_LINKS: &str = "
        select 'd' || level || '_' || k as member,
          case when level = 1 then 'root' else 'd' || (level - 1) || '_' || (k * 7919 % 500) end as role
        from generate_series(1, 20) level, generate_series(0, 499) k";

    /// The drive model over the 20-level tree, its folder links declared as `links`, where tenant
    /// may read everything.
    fn deep_drive(links: Links) {
        Spi::run(&format!(
            "select pgcasbin.create_model($m${conf}$m$, 'drive', max_hierarchy_level => 64);
             insert into pgcasbin.rule_drive__g (member, role) values ('viewer', 'read');
             insert into pgcasbin.rule_drive__g2 (member, role) {DEEP_TREE_LINKS};
             insert into pgcasbin.rule_drive__p (sub, dom, obj, act) values ('tenant', 'd', 'root', 'viewer');
             analyze pgcasbin.rule_drive__p, pgcasbin.rule_drive__g, pgcasbin.rule_drive__g2;",
            conf = drive_conf(links)
        ))
        .unwrap();
    }

    /// A new file under folder d20_(i % 500), at the bottom.
    fn deep_add_file(b: &mut Bencher, links: Links) {
        deep_drive(links);
        write_loop(
            b,
            500,
            "insert into pgcasbin.rule_drive__g2 (member, role) values ($1[1], $1[2]) returning 1",
            |i, _| vec![texts(&[&format!("f{i}"), &format!("d20_{}", i % 500)])],
        );
    }

    /// Moves folder d5_k, with the folders below it, from its level-4 folder to the next one and
    /// back, rotating through k.
    fn deep_move_dir(b: &mut Bencher, links: Links) {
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
    fn deep_check(b: &mut Bencher, links: Links) {
        deep_drive(links);
        let mut i = 0;
        b.iter(move || {
            i += 1;
            Spi::get_one::<bool>(&format!(
                "select pgcasbin.enforce(array['tenant', 'd', 'd20_{}', 'read', '{NOW}'], 'drive')",
                i % 500
            ))
            .unwrap()
        });
    }

    /// Loads the 10000 links of the 20-level tree into a new model in one statement.
    fn deep_load(b: &mut Bencher, links: Links) {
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
                    "insert into pgcasbin.rule_{model}__g2 (member, role) {DEEP_TREE_LINKS}"
                ))
                .unwrap()
            },
            BatchSize::PerIteration,
        );
    }

    macro_rules! deep_tree {
        ($($links:ident => $prefix:ident;)*) => { pastey::paste! {$(
            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<$prefix _add_file>](b: &mut Bencher) {
                deep_add_file(b, Links::$links);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<$prefix _move_dir>](b: &mut Bencher) {
                deep_move_dir(b, Links::$links);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<$prefix _check>](b: &mut Bencher) {
                deep_check(b, Links::$links);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<$prefix _load>](b: &mut Bencher) {
                deep_load(b, Links::$links);
            }
        )*}};
    }

    // The 20-level tree with each declaration of its folder links.
    deep_tree! {
        Tree => deep_tree_tree;
        LeafyTree => deep_tree_leafy;
        DeepTree => deep_tree_deep;
        DeepLeafyTree => deep_tree_leafy_deep;
    }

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

    /// u1 may read 65 of the entries of `big`, but about 3700 nodes in all, more than the
    /// default pgcasbin.candidate_limit.
    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_folder_list_few_visible(b: &mut Bencher) {
        folder_list(b, 10_000, "u1", 1000);
    }

    /// As above, listing up to 10000 candidates.
    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_folder_list_few_visible_limit_10k(b: &mut Bencher) {
        folder_list(b, 10_000, "u1", 10_000);
    }

    /// u2 may read every entry of `big`.
    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_folder_list_all_visible(b: &mut Bencher) {
        folder_list(b, 10_000, "u2", 1000);
    }

    /// Checks 100 entries of `big` for u1 by id, as a batch check does: the folder is a request
    /// field read per row, so each entry is checked on its own.
    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_folder_batch_100(b: &mut Bencher) {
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

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_sparse_list_44_grants(b: &mut Bencher) {
        drive_sparse_list(b, 44, Links::Plain);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_sparse_list_1044_grants(b: &mut Bencher) {
        drive_sparse_list(b, 1044, Links::Plain);
    }
}
