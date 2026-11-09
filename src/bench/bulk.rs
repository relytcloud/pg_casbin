//! Inserting a batch of policies or role links in one statement. Each iteration starts from empty
//! tables; pgrx-bench times that truncate too.

use pgrx::prelude::*;

#[pg_schema]
mod benches {
    use super::super::*;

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

    /// The rules an iteration inserts in one statement.
    #[derive(Clone, Copy)]
    enum Load {
        Policies,
        Roles,
    }

    impl Load {
        fn insert_stmt(self, n: u64) -> String {
            let insert = match self {
                Load::Policies => format!(
                    "insert into pgcasbin.rule_bulk__p (sub, obj, act)
                     select 'r' || i % 10, 'o' || i, 'read' from generate_series(1, {n}) i"
                ),
                Load::Roles => format!(
                    "insert into pgcasbin.rule_bulk__g (member, role)
                     select 'u' || i, 'r' || i % 10 from generate_series(1, {n}) i"
                ),
            };
            format!("with i as ({insert} returning 1) select count(*) = {n} from i")
        }
    }

    fn bulk(b: &mut Bencher, n: u64, load: Load) {
        Spi::run(&format!(
            "select pgcasbin.create_model($m${MODEL}$m$, 'bulk')"
        ))
        .unwrap();
        let stmt = prepare(&load.insert_stmt(n), &[]);
        b.iter_batched(
            || Spi::run("truncate pgcasbin.rule_bulk__p, pgcasbin.rule_bulk__g").unwrap(),
            move |()| {
                let done = Spi::connect_mut(|client| {
                    client
                        .update(&stmt, Some(1), &[])?
                        .first()
                        .get_one::<bool>()
                });
                assert_eq!(done.unwrap(), Some(true));
            },
            BatchSize::PerIteration,
        );
    }

    macro_rules! bulk {
        ($($n:literal => $size:ident;)*) => { pastey::paste! {$(
            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 5_000)]
            fn [<bulk_insert $size>](b: &mut Bencher) {
                bulk(b, $n, Load::Policies);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 5_000)]
            fn [<bulk_insert_roles $size>](b: &mut Bencher) {
                bulk(b, $n, Load::Roles);
            }
        )*}};
    }

    bulk! {
        1_000 => _1k;
        10_000 => _10k;
    }
}
