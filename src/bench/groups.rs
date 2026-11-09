//! Users in groups: a DAG of 100 groups in three levels, a third of them with two parents, and
//! 10000 users in one to three groups each, which are its leaves. Groups read 2000 objects.

use pgrx::prelude::*;

#[pg_schema]
mod benches {
    use super::super::*;

    const GROUPS: &str = "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[role_definition]
g = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
";

    const USERS: u64 = 10_000;

    /// The groups model, with g hinted leafy if `leafy`.
    fn conf(leafy: bool) -> String {
        if leafy {
            GROUPS.replace("g = _, _\n", "g = _, _\n#[pg_casbin.hints] leafy\n")
        } else {
            GROUPS.to_owned()
        }
    }

    /// Links of groups g10..g99 to their parents among g0..g9, a second one for every third group,
    /// and of each user to its groups among g10..g99.
    const LINKS: &str = "
        select 'g' || k as member, 'g' || (k - 10) / 9 as role from generate_series(10, 99) k
        union
        select 'g' || k, 'g' || ((k - 10) / 9 + 1) % 10 from generate_series(10, 99) k where k % 3 = 0
        union
        select 'u' || i, 'g' || (10 + i % 90) from generate_series(0, 9999) i
        union
        select 'u' || i, 'g' || (10 + i * 7 % 90) from generate_series(0, 9999) i
        union
        select 'u' || i, 'g' || (10 + i * 13 % 90) from generate_series(0, 9999) i where i % 5 = 0";

    /// The model `groups` with its links and rules, and table `obj` of the objects.
    fn groups(leafy: bool) {
        Spi::run(&format!(
            "select pgcasbin.create_model($m${conf}$m$, 'groups');
             insert into pgcasbin.rule_groups__g (member, role) {LINKS};
             insert into pgcasbin.rule_groups__p (sub, obj, act)
               select 'g' || k, 'o' || (k * 20 + j) % 2000, 'read'
               from generate_series(0, 99) k, generate_series(0, 19) j;
             create temp table obj (id text primary key);
             insert into obj select 'o' || j from generate_series(0, 1999) j;
             analyze obj, pgcasbin.rule_groups__p, pgcasbin.rule_groups__g, pgcasbin._role_closure_groups__g;",
            conf = conf(leafy)
        ))
        .unwrap();
    }

    /// A new user n(i) joins group g(10 + i % 90).
    fn add_member(b: &mut Bencher, leafy: bool) {
        groups(leafy);
        let stmt = prepare(
            "insert into pgcasbin.rule_groups__g (member, role) values ($1, $2) returning 1",
            &[PgOid::from(pg_sys::TEXTOID), PgOid::from(pg_sys::TEXTOID)],
        );
        let mut i = 0;
        b.iter(move || {
            i += 1;
            let args = [format!("n{i}").into(), format!("g{}", 10 + i % 90).into()];
            let done =
                Spi::connect_mut(|client| client.update(&stmt, None, &args).map(|t| t.len()));
            assert_eq!(done.unwrap(), 1);
        });
    }

    /// Whether user u(i * 7919 % 10000) may read object o(i % 2000).
    fn check(b: &mut Bencher, leafy: bool) {
        groups(leafy);
        let stmt = prepare(
            "select pgcasbin.enforce(array[$1, $2, 'read'], 'groups')",
            &[PgOid::from(pg_sys::TEXTOID), PgOid::from(pg_sys::TEXTOID)],
        );
        let mut i: u64 = 0;
        b.iter(move || {
            i += 1;
            let args = [
                format!("u{}", i * 7919 % USERS).into(),
                format!("o{}", i % 2000).into(),
            ];
            Spi::connect(|client| client.select(&stmt, None, &args)?.first().get_one::<bool>())
                .unwrap()
        });
    }

    /// The objects user u(i * 7919 % 10000) may read, of the 2000.
    fn list(b: &mut Bencher, leafy: bool) {
        groups(leafy);
        let stmt = prepare(
            "select count(*) from obj o where pgcasbin.enforce(array[$1, o.id, 'read'], 'groups')",
            &[PgOid::from(pg_sys::TEXTOID)],
        );
        let mut i: u64 = 0;
        b.iter(move || {
            i += 1;
            let args = [format!("u{}", i * 7919 % USERS).into()];
            let n =
                Spi::connect(|client| client.select(&stmt, None, &args)?.first().get_one::<i64>());
            assert!(n.unwrap().unwrap() > 0);
        });
    }

    /// Loads the groups and the 24000 memberships into a new model in one statement.
    fn load(b: &mut Bencher, leafy: bool) {
        let conf = conf(leafy);
        let mut i = 0;
        b.iter_batched(
            move || {
                i += 1;
                let model = format!("groups{i}");
                Spi::run(&format!(
                    "select pgcasbin.create_model($m${conf}$m$, '{model}')"
                ))
                .unwrap();
                model
            },
            |model| {
                Spi::run(&format!(
                    "insert into pgcasbin.rule_{model}__g (member, role) {LINKS}"
                ))
                .unwrap()
            },
            BatchSize::PerIteration,
        );
    }

    macro_rules! groups_benches {
        ($($leafy:literal => $cell:ident;)*) => { pastey::paste! {$(
            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<groups_add_member $cell>](b: &mut Bencher) {
                add_member(b, $leafy);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<groups_check $cell>](b: &mut Bencher) {
                check(b, $leafy);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<groups_list $cell>](b: &mut Bencher) {
                list(b, $leafy);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
            fn [<groups_load $cell>](b: &mut Bencher) {
                load(b, $leafy);
            }
        )*}};
    }

    groups_benches! {
        false => _plain;
        true => _leafy;
    }
}
