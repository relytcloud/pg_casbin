//! pg_casbin against casbin-rs over a [#rules, #roles] matrix: enforce, add_policy, add_member and add_inherit.

use pgrx::prelude::*;

#[pg_schema]
mod benches {
    use super::super::*;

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
        p.chain(hierarchy).chain(members).join("\n")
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
             insert into pgcasbin.rule_bench__p (sub, obj, act)
               select 'r' || i % {roles}, 'o' || i, 'read' from generate_series(0, {rules} - 1) i;
             insert into pgcasbin.rule_bench__g (member, role)
               select 'r' || r, 'r' || (r - 1) / 4 from generate_series(1, {roles} - 1) r
               union all
               select 'u' || u, 'r' || u % {roles} from generate_series(0, {USERS} - 1) u;
             analyze pgcasbin.rule_bench__p, pgcasbin.rule_bench__g;
             analyze pgcasbin._role_closure_bench__g;"
        ))
        .unwrap();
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
        let insert = match write {
            Write::Policy => {
                "insert into pgcasbin.rule_bench__p (sub, obj, act) values ($1[1], $1[2], $1[3])"
            }
            Write::Member | Write::Inherit => {
                "insert into pgcasbin.rule_bench__g (member, role) values ($1[1], $1[2])"
            }
        };
        let stmt = prepare(
            &format!("{insert} returning 1"),
            &[PgOid::from(pg_sys::TEXTARRAYOID)],
        );
        let mut i = 0;
        b.iter(move || {
            i += 1;
            let args = [write.rule(i, roles).into()];
            let added =
                Spi::connect_mut(|client| client.update(&stmt, None, &args).map(|t| t.len()));
            assert_eq!(added.unwrap(), 1);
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
}
