//! Top-k search over the items a user may read: 10000 items in 100 folders (g2), ranked by a
//! btree-indexed score standing in for a vector or BM25 index, for users reading 50%, 10%, 1% and
//! 0.1% of the items; `_srf` list few allowed items with pgcasbin.candidate_form = 'srf',
//! `known_set` asks for items u01 or u1 may read, and `generic` runs a generic plan taking the user
//! as a parameter.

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
g2 = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act
";

    /// u50, u10 and u1 read 50, 10 and 1 folders; u01 reads 10 items.
    fn items() {
        Spi::run(&format!(
            "select pgcasbin.create_model($m${MODEL}$m$, 'topk');
             select setseed(0.5);
             create temp table item (id text primary key, folder int, score float8);
             insert into item select 'i' || i, i % 100, random() from generate_series(1, 10000) i;
             create index on item (score);
             insert into pgcasbin.rule_topk__g2 (member, role) select id, 'f' || folder from item;
             insert into pgcasbin.rule_topk__p (sub, obj, act)
               select 'u50', 'f' || f, 'read' from generate_series(0, 49) f union all
               select 'u10', 'f' || f, 'read' from generate_series(0, 9) f union all
               select 'u1', 'f7', 'read' union all
               select 'u01', 'i' || i, 'read' from generate_series(1001, 1010) i;
             analyze item;
             analyze pgcasbin.rule_topk__p, pgcasbin.rule_topk__g2;
             analyze pgcasbin._role_closure_topk__g, pgcasbin._role_closure_topk__g2;"
        ))
        .unwrap();
    }

    /// The 10 best-scored items `user` may read, with enforce listing few allowed items as
    /// pgcasbin.candidate_form `form`.
    fn topk(b: &mut Bencher, user: &str, form: &str) {
        topk_where(
            b,
            &format!("pgcasbin.enforce(array['{user}', item.id, 'read'], 'topk')"),
            form,
        );
    }

    /// The 10 best-scored items for which `condition` holds.
    fn topk_where(b: &mut Bencher, condition: &str, form: &str) {
        items();
        Spi::run(&format!("set pgcasbin.candidate_form = '{form}'")).unwrap();
        let stmt = prepare(
            &format!("select id from item where {condition} order by score limit 10"),
            &[],
        );
        b.iter(move || {
            let n = Spi::connect(|client| client.select(&stmt, None, &[]).map(|t| t.len()));
            assert_eq!(n.unwrap(), 10);
        });
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn topk_50pct_10k_items(b: &mut Bencher) {
        topk(b, "u50", "array");
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn topk_10pct_10k_items(b: &mut Bencher) {
        topk(b, "u10", "array");
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn topk_1pct_10k_items(b: &mut Bencher) {
        topk(b, "u1", "array");
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn topk_01pct_10k_items(b: &mut Bencher) {
        topk(b, "u01", "array");
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn topk_1pct_10k_items_srf(b: &mut Bencher) {
        topk(b, "u1", "srf");
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn topk_01pct_10k_items_srf(b: &mut Bencher) {
        topk(b, "u01", "srf");
    }

    /// u01 and u1 together, given as a set of subjects.
    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn topk_known_set_10k_items(b: &mut Bencher) {
        topk_where(
            b,
            "exists (select 1 from unnest(array['u01', 'u1']) s \
             where pgcasbin.enforce(array[s, item.id, 'read'], 'topk'))",
            "array",
        );
    }

    /// The 10 best-scored items `user` may read, from a generic plan of a statement taking the
    /// user as a parameter.
    fn topk_generic(b: &mut Bencher, user: &str) {
        items();
        Spi::run("set plan_cache_mode = force_generic_plan").unwrap();
        let stmt = prepare(
            "select id from item where pgcasbin.enforce(array[$1, item.id, 'read'], 'topk') \
             order by score limit 10",
            &[PgOid::from(pg_sys::TEXTOID)],
        );
        let user = user.to_owned();
        b.iter(move || {
            let n = Spi::connect(|client| {
                client
                    .select(&stmt, None, &[user.as_str().into()])
                    .map(|t| t.len())
            });
            assert_eq!(n.unwrap(), 10);
        });
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn topk_generic_50pct_10k_items(b: &mut Bencher) {
        topk_generic(b, "u50");
    }

    #[pg_bench(sample_size = 10, warm_up_time_ms = 1_000, measurement_time_ms = 3_000)]
    fn topk_generic_01pct_10k_items(b: &mut Bencher) {
        topk_generic(b, "u01");
    }
}
