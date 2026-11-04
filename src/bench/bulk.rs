//! Adding a batch of rules in one call (`add_policies`, `add_roles`) next to building its `text[][]`
//! argument alone and inserting the same rows into the model's table. Each iteration starts from
//! an empty table; pgrx-bench times that truncate too, so subtract `bulk_build`.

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

    /// What an iteration does with a batch of `n` rules.
    #[derive(Clone, Copy)]
    enum Load {
        /// Only builds the `text[][]` the functions take.
        Build,
        AddPolicies,
        AddRoles,
        /// Inserts the policies into the model's table: no argument to unpack, same triggers.
        Insert,
    }

    impl Load {
        fn sql(self, n: u64) -> String {
            let policies = format!(
                "array(select array['r' || i % 10, 'o' || i, 'read'] from generate_series(1, {n}) i)"
            );
            let roles = format!(
                "array(select array['u' || i, 'r' || i % 10] from generate_series(1, {n}) i)"
            );
            match self {
                Load::Build => format!("select cardinality({policies}) = {n} * 3"),
                Load::AddPolicies => {
                    format!("select pgcasbin.add_policies({policies}, model => 'bulk')")
                }
                Load::AddRoles => format!("select pgcasbin.add_roles({roles}, model => 'bulk')"),
                Load::Insert => format!(
                    "with i as (insert into pgcasbin.rule_bulk__p (ptype, v0, v1, v2)
                       select 'p', 'r' || i % 10, 'o' || i, 'read' from generate_series(1, {n}) i
                       returning 1)
                     select count(*) = {n} from i"
                ),
            }
        }
    }

    fn bulk(b: &mut Bencher, n: u64, load: Load) {
        Spi::run(&format!(
            "select pgcasbin.create_model($m${MODEL}$m$, 'bulk')"
        ))
        .unwrap();
        let stmt = prepare(&load.sql(n), &[]);
        b.iter_batched(
            || Spi::run("truncate pgcasbin.rule_bulk").unwrap(),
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
            fn [<bulk_build $size>](b: &mut Bencher) {
                bulk(b, $n, Load::Build);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 5_000)]
            fn [<bulk_add_policies $size>](b: &mut Bencher) {
                bulk(b, $n, Load::AddPolicies);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 5_000)]
            fn [<bulk_add_roles $size>](b: &mut Bencher) {
                bulk(b, $n, Load::AddRoles);
            }

            #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 5_000)]
            fn [<bulk_insert $size>](b: &mut Bencher) {
                bulk(b, $n, Load::Insert);
            }
        )*}};
    }

    bulk! {
        1_000 => _1k;
        10_000 => _10k;
    }
}
