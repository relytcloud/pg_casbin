//! `cargo pgrx bench`: pg_casbin against casbin-rs over a [#rules, #roles] matrix, for enforce and
//! for adding a rule (`add_policy`), a user to a role (`add_member`) and a parent to a role
//! (`add_inherit`). Each write adds a new rule; casbin-rs only updates its in-memory model.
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
//! 100 drives in one model, as domains of g2.
//!
//! Compare fitting in memory with spilling out of shared_buffers:
//!
//!     cargo pgrx bench --group-name memory --postgresql-conf shared_buffers=4GB
//!     cargo pgrx bench --group-name disk --postgresql-conf shared_buffers=8MB

use pgrx::prelude::*;

#[pg_schema]
mod benches {
    use casbin::{CoreApi, DefaultModel, Enforcer, MgmtApi, StringAdapter};
    use pgrx::prelude::*;
    use pgrx::spi::{OwnedPreparedStatement, PreparedStatement};
    use pgrx_bench::{BatchSize, Bencher, black_box};

    const USERS: u64 = 10_000;

    const MODEL: &str = "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[role_definition]
g = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.obj == p.obj && r.act == p.act && g(r.sub, p.sub)
";

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (z ^ (z >> 31)) % n
        }
    }

    fn requests(rules: u64, roles: u64) -> Vec<Vec<String>> {
        let mut rng = SplitMix64(42);
        std::iter::repeat_with(|| {
            let u = rng.below(USERS);
            let o = if rng.below(2) == 0 {
                u % roles + roles * rng.below(rules / roles)
            } else {
                rng.below(rules)
            };
            vec![format!("u{u}"), format!("o{o}"), "read".to_owned()]
        })
        .take(4096)
        .collect()
    }

    fn policy(rules: u64, roles: u64) -> String {
        let p = (0..rules).map(|i| format!("p, r{}, o{i}, read", i % roles));
        let hierarchy = (1..roles).map(|r| format!("g, r{r}, r{}", (r - 1) / 4));
        let members = (0..USERS).map(|u| format!("g, u{u}, r{}", u % roles));
        p.chain(hierarchy)
            .chain(members)
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// A rule no cell holds yet, for the `i`th iteration of a write benchmark.
    #[derive(Clone, Copy)]
    enum Write {
        /// p: role r(i % roles) reads new object n(i).
        Policy,
        /// g: new user n(i) joins role r(i % roles).
        Member,
        /// g: role r(i % roles), with all its members, inherits new role n(i).
        Inherit,
    }

    impl Write {
        fn rule(self, i: u64, roles: u64) -> Vec<String> {
            let (old, new) = (format!("r{}", i % roles), format!("n{i}"));
            match self {
                Write::Policy => vec![old, new, "read".to_owned()],
                Write::Member => vec![new, old],
                Write::Inherit => vec![old, new],
            }
        }
    }

    fn casbin_rs(rules: u64, roles: u64) -> Enforcer {
        pollster::block_on(async {
            let m = DefaultModel::from_str(MODEL).await.unwrap();
            Enforcer::new(m, StringAdapter::new(policy(rules, roles)))
                .await
                .unwrap()
        })
    }

    fn pg_casbin(rules: u64, roles: u64) {
        Spi::run(&format!(
            "select pgcasbin.create_model($m${MODEL}$m$, 'bench');
             select pgcasbin.add_policies(array(
               select array['r' || i % {roles}, 'o' || i, 'read'] from generate_series(0, {rules} - 1) i
             ), model => 'bench');
             select pgcasbin.add_roles(array(
               select array['r' || r, 'r' || (r - 1) / 4] from generate_series(1, {roles} - 1) r
               union all
               select array['u' || u, 'r' || u % {roles}] from generate_series(0, {USERS} - 1) u
             ), model => 'bench');
             analyze pgcasbin.rule;
             analyze pgcasbin.role_closure;"
        ))
        .unwrap();
    }

    fn prepare(sql: &str, args: &[PgOid]) -> OwnedPreparedStatement {
        Spi::connect(|client| client.prepare(sql, args).map(PreparedStatement::keep)).unwrap()
    }

    fn rs_enforce(b: &mut Bencher, rules: u64, roles: u64) {
        let e = casbin_rs(rules, roles);
        let reqs = requests(rules, roles);
        let mut i = 0;
        b.iter(move || {
            i += 1;
            e.enforce(black_box(reqs[i % reqs.len()].clone())).unwrap()
        });
    }

    fn pg_enforce(b: &mut Bencher, rules: u64, roles: u64) {
        pg_casbin(rules, roles);
        let reqs = requests(rules, roles);
        let text = PgOid::from(pg_sys::TEXTOID);
        let stmt = prepare(
            "select pgcasbin.enforce(array[$1, $2, $3], 'bench')",
            &[text, text, text],
        );
        let mut i = 0;
        b.iter(move || {
            i += 1;
            let r = &reqs[i % reqs.len()];
            let args = [
                r[0].as_str().into(),
                r[1].as_str().into(),
                r[2].as_str().into(),
            ];
            Spi::connect(|client| {
                client
                    .select(&stmt, Some(1), &args)?
                    .first()
                    .get_one::<bool>()
            })
            .unwrap()
        });
    }

    fn rs_write(b: &mut Bencher, rules: u64, roles: u64, write: Write) {
        let mut e = casbin_rs(rules, roles);
        e.enable_auto_save(false);
        let mut i = 0;
        b.iter(move || {
            i += 1;
            let rule = write.rule(i, roles);
            let added = pollster::block_on(match write {
                Write::Policy => e.add_policy(rule),
                Write::Member | Write::Inherit => e.add_grouping_policy(rule),
            });
            assert!(added.unwrap());
        });
    }

    fn pg_write(b: &mut Bencher, rules: u64, roles: u64, write: Write) {
        pg_casbin(rules, roles);
        let f = match write {
            Write::Policy => "add_policy",
            Write::Member | Write::Inherit => "add_role",
        };
        let stmt = prepare(
            &format!("select pgcasbin.{f}($1, model => 'bench')"),
            &[PgOid::from(pg_sys::TEXTARRAYOID)],
        );
        let mut i = 0;
        b.iter(move || {
            i += 1;
            let args = [write.rule(i, roles).into()];
            let added = Spi::connect_mut(|client| {
                client
                    .update(&stmt, Some(1), &args)?
                    .first()
                    .get_one::<bool>()
            });
            assert_eq!(added.unwrap(), Some(true));
        });
    }

    macro_rules! matrix {
        ($($rules:literal, $roles:literal => $cell:ident;)*) => { pastey::paste! {$(
            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<rs_enforce $cell>](b: &mut Bencher) {
                rs_enforce(b, $rules, $roles);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<pg_enforce $cell>](b: &mut Bencher) {
                pg_enforce(b, $rules, $roles);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<rs_add_policy $cell>](b: &mut Bencher) {
                rs_write(b, $rules, $roles, Write::Policy);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<pg_add_policy $cell>](b: &mut Bencher) {
                pg_write(b, $rules, $roles, Write::Policy);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<rs_add_member $cell>](b: &mut Bencher) {
                rs_write(b, $rules, $roles, Write::Member);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<pg_add_member $cell>](b: &mut Bencher) {
                pg_write(b, $rules, $roles, Write::Member);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<rs_add_inherit $cell>](b: &mut Bencher) {
                rs_write(b, $rules, $roles, Write::Inherit);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<pg_add_inherit $cell>](b: &mut Bencher) {
                pg_write(b, $rules, $roles, Write::Inherit);
            }
        )*}};
    }

    matrix! {
        1_000, 10 => _1k_rules_10_roles;
        1_000, 100 => _1k_rules_100_roles;
        1_000, 1_000 => _1k_rules_1k_roles;
        10_000, 10 => _10k_rules_10_roles;
        10_000, 100 => _10k_rules_100_roles;
        10_000, 1_000 => _10k_rules_1k_roles;
        10_000, 10_000 => _10k_rules_10k_roles;
        100_000, 10 => _100k_rules_10_roles;
        100_000, 100 => _100k_rules_100_roles;
        100_000, 1_000 => _100k_rules_1k_roles;
        100_000, 10_000 => _100k_rules_10k_roles;
        1_000_000, 10 => _1m_rules_10_roles;
        1_000_000, 100 => _1m_rules_100_roles;
        1_000_000, 1_000 => _1m_rules_1k_roles;
        1_000_000, 10_000 => _1m_rules_10k_roles;
    }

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

    /// A drive of `nodes` nodes, n(k) a child of n((k - 1) / 10), where tenant may read
    /// everything, plus `homes` 20000 home directories (no g2 link) with one manager each.
    /// u1 may read 20 of them and holds `grants` more grants on tree nodes.
    /// `inode(id, parent)` lists the nodes for directory listings.
    fn drive(nodes: u64, grants: u64) {
        Spi::run(&format!(
            "select pgcasbin.create_model($m${DRIVE}$m$, 'drive', max_hierarchy_level => 64);
             select pgcasbin.add_roles(array[
               array['viewer', 'read'], array['editor', 'viewer'], array['editor', 'update'],
               array['editor', 'create'], array['editor', 'delete'], array['manager', 'editor'],
               array['manager', 'manage']
             ], 'g', 'drive');
             select pgcasbin.add_roles(array(
               select array['n' || k, 'n' || (k - 1) / 10] from generate_series(1, {nodes} - 1) k
             ), 'g2', 'drive');
             select pgcasbin.add_policies(array(
               select array['tenant', 'd', 'n0', 'viewer', '']
               union all
               select array['u' || (j + 100), 'd', 'home' || j, 'manager', '']
               from generate_series(0, 19999) j
               union all
               select array['u1', 'd', 'home' || j * 1000, 'viewer', ''] from generate_series(0, 19) j
               union all
               select array['u1', 'd', 'n' || k * ({nodes} / {grants}), 'editor', '']
               from generate_series(0, {grants} - 1) k
             ), model => 'drive');
             create temp table inode (id text primary key, parent text);
             insert into inode select 'n' || k, case when k > 0 then 'n' || (k - 1) / 10 end
             from generate_series(0, {nodes} - 1) k;
             insert into inode values ('homes', 'n0');
             insert into inode select 'home' || j, 'homes' from generate_series(0, 19999) j;
             create index on inode (parent);
             analyze inode;
             analyze pgcasbin.rule;
             analyze pgcasbin.role_closure;"
        ))
        .unwrap();
    }

    /// Runs `sql` on a drive of `nodes` nodes with the `i`th iteration's text arguments.
    fn drive_write(
        b: &mut Bencher,
        nodes: u64,
        sql: &'static str,
        args: fn(u64, u64) -> Vec<Vec<String>>,
    ) {
        drive(nodes, 44);
        write_loop(b, nodes, sql, args);
    }

    /// Runs `sql` with the `i`th iteration's text arguments, expecting `true`.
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
            let done = Spi::connect_mut(|client| {
                client
                    .update(&stmt, Some(1), &args)?
                    .first()
                    .get_one::<bool>()
            });
            assert_eq!(done.unwrap(), Some(true));
        });
    }

    fn texts(values: &[&str]) -> Vec<String> {
        values.iter().map(ToString::to_string).collect()
    }

    /// A new file under node n(i % nodes).
    fn drive_add_file(b: &mut Bencher, nodes: u64) {
        drive_write(
            b,
            nodes,
            "select pgcasbin.add_role($1, 'g2', 'drive')",
            |i, nodes| vec![texts(&[&format!("f{i}"), &format!("n{}", i % nodes)])],
        );
    }

    /// Moves one of the 100 directories n11..n110 (a 1/100 of the tree each) to the next of the
    /// top directories n1..n10. Rotating through them keeps the dead closure rows the uncommitted
    /// moves leave behind spread over many keys.
    fn drive_move_dir(b: &mut Bencher, nodes: u64) {
        drive_write(
            b,
            nodes,
            "select pgcasbin.update_role($1, $2, 'g2', 'drive')",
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
            "select pgcasbin.add_policy($1, model => 'drive')",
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
    fn drive_sparse_list(b: &mut Bencher, grants: u64) {
        drive(10_000, grants);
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
    fn drive_move_big_dir(b: &mut Bencher, nodes: u64) {
        drive_write(
            b,
            nodes,
            "select pgcasbin.update_role($1, $2, 'g2', 'drive')",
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
    fn drive_stop_restore_inheritance(b: &mut Bencher, nodes: u64) {
        drive(nodes, 44);
        let link = PgOid::from(pg_sys::TEXTARRAYOID);
        let stop = prepare("select pgcasbin.remove_role($1, 'g2', 'drive')", &[link]);
        let restore = prepare("select pgcasbin.add_role($1, 'g2', 'drive')", &[link]);
        let mut i = 0;
        b.iter(move || {
            i += 1;
            let dir = 11 + (i - 1) / 2 % 100;
            let stmt = if i % 2 == 1 { &stop } else { &restore };
            let args = [texts(&[&format!("n{dir}"), &format!("n{}", (dir - 1) / 10)]).into()];
            let done = Spi::connect_mut(|client| {
                client
                    .update(stmt, Some(1), &args)?
                    .first()
                    .get_one::<bool>()
            });
            assert_eq!(done.unwrap(), Some(true));
        });
    }

    /// The five permission bits (read 1, update 2, create 4, delete 8, manage 16) of node
    /// n(i % nodes) for u1 or tenant, planned on every call as an application sends it.
    fn drive_stat_bits(b: &mut Bencher, nodes: u64) {
        drive(nodes, 44);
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
                })
                .collect::<Vec<_>>()
                .join(" | ");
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

    /// Adds the first `links` links of the tree, by depth, in one statement to a new model, as when
    /// a model is loaded from existing data: its tables have no statistics yet.
    fn drive_bulk_load(b: &mut Bencher, links: u64) {
        Spi::run(TREE_LINKS).unwrap();
        let mut i = 0;
        b.iter_batched(
            move || {
                i += 1;
                let model = format!("bulk{i}");
                Spi::run(&format!(
                    "select pgcasbin.create_model($m${DRIVE}$m$, '{model}', max_hierarchy_level => 20)"
                ))
                .unwrap();
                model
            },
            move |model| {
                Spi::get_one::<bool>(&format!(
                    "select pgcasbin.add_roles(array(
                       select array[child, parent] from tree_links order by depth, child limit {links}
                     ), 'g2', '{model}')"
                ))
                .unwrap()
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
             select pgcasbin.add_roles(array[
               array['viewer', 'read'], array['editor', 'viewer'], array['editor', 'update'],
               array['editor', 'create'], array['editor', 'delete'], array['manager', 'editor'],
               array['manager', 'manage']
             ], 'g', 'drive');
             select pgcasbin.add_roles(array(
               select array['n' || k, 'n' || (k - 1) / 10, 'd' || j]
               from generate_series(0, {DRIVE_COUNT} - 1) j, generate_series(1, {per_drive} - 1) k
             ), 'g2', 'drive');
             select pgcasbin.add_policies(array(
               select array['tenant', 'd' || j, 'n0', 'viewer', ''] from generate_series(0, {DRIVE_COUNT} - 1) j
             ), model => 'drive');
             analyze pgcasbin.rule;
             analyze pgcasbin.role_closure;"
        ))
        .unwrap();
    }

    /// A new file under node n(i % per_drive) of drive d(i % 100).
    fn drives_add_file(b: &mut Bencher, per_drive: u64) {
        drives(per_drive);
        write_loop(
            b,
            per_drive,
            "select pgcasbin.add_role($1, 'g2', 'drive')",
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
            "select pgcasbin.update_role($1, $2, 'g2', 'drive')",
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
                drive_add_file(b, $nodes);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<drive_move_dir $cell>](b: &mut Bencher) {
                drive_move_dir(b, $nodes);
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
        drive_move_big_dir(b, 10_000);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_stop_restore_inheritance_10k_nodes(b: &mut Bencher) {
        drive_stop_restore_inheritance(b, 10_000);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_stat_bits_10k_nodes(b: &mut Bencher) {
        drive_stat_bits(b, 10_000);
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
    fn drive_bulk_load_8k_links(b: &mut Bencher) {
        drive_bulk_load(b, 8_000);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_sparse_list_44_grants(b: &mut Bencher) {
        drive_sparse_list(b, 44);
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn drive_sparse_list_1044_grants(b: &mut Bencher) {
        drive_sparse_list(b, 1044);
    }
}
