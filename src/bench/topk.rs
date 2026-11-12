//! Top-k search over the items a user may read: 10000 items in 100 folders (g2), ranked by a
//! btree-indexed score standing in for a vector or BM25 index, for users reading 50%, 10%, 1% and
//! 0.1% of the items, among 2000 other users reading 5 folders each; `_srf` list few allowed items with pgcasbin.candidate_form = 'srf',
//! `known_set` asks for items u01 or u1 may read, and `generic` runs a generic plan taking the user
//! as a parameter. `bm25_` rank by a ParadeDB (pg_search) BM25 score, which pg_search computes inside
//! its index only when LIMIT sits right above its scan; they need pg_search installed.
//! `vector_` rank by distance to a vector with a pgvector HNSW index, which reads rows in distance
//! order; pgvecto.rs returns no rows after 255 index scans in a transaction, so it is not benched.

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
               select 'o' || u, 'f' || (u * 7 + j * 13) % 100, 'read'
               from generate_series(1, 2000) u, generate_series(1, 5) j union all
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

    /// The 10 best-scored items for which `where_clause` holds.
    fn topk_where(b: &mut Bencher, where_clause: &str, form: &str) {
        items();
        Spi::run(&format!("set pgcasbin.candidate_form = '{form}'")).unwrap();
        let stmt = prepare(
            &format!("select id from item where {where_clause} order by score limit 10"),
            &[],
        );
        b.iter(move || {
            let n = Spi::connect(|client| client.select(&stmt, None, &[]).map(|t| t.len()));
            assert_eq!(n.unwrap(), 10);
        });
    }

    bench! {
        fn topk_50pct_10k_items(b) {
            topk(b, "u50", "array");
        }

        fn topk_10pct_10k_items(b) {
            topk(b, "u10", "array");
        }

        fn topk_1pct_10k_items(b) {
            topk(b, "u1", "array");
        }

        fn topk_01pct_10k_items(b) {
            topk(b, "u01", "array");
        }

        fn topk_1pct_10k_items_srf(b) {
            topk(b, "u1", "srf");
        }

        fn topk_01pct_10k_items_srf(b) {
            topk(b, "u01", "srf");
        }

        /// u01 and u1 together, given as a set of subjects.
        fn topk_known_set_10k_items(b) {
            topk_where(
                b,
                "exists (select 1 from unnest(array['u01', 'u1']) s \
                 where pgcasbin.enforce(array[s, item.id, 'read'], 'topk'))",
                "array",
            );
        }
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
        let args = [user.into()];
        b.iter(move || {
            let n = Spi::connect(|client| client.select(&stmt, None, &args).map(|t| t.len()));
            assert_eq!(n.unwrap(), 10);
        });
    }

    bench! {
        fn topk_generic_50pct_10k_items(b) {
            topk_generic(b, "u50");
        }

        fn topk_generic_01pct_10k_items(b) {
            topk_generic(b, "u01");
        }
    }

    /// `items` with 5 to 24 of 50 words each and a BM25 index; about 44% match `w7 w8`.
    fn bm25_items() {
        Spi::run(&format!(
            "create extension if not exists pg_search cascade;
             select pgcasbin.create_model($m${MODEL}$m$, 'topk');
             select setseed(0.5);
             create table item (id int primary key, folder int, body text);
             insert into item select i, i % 100,
               (select string_agg('w' || floor(random() * 50)::int, ' ')
                from generate_series(1, 5 + i % 20))
             from generate_series(1, 10000) i;
             create index on item using paradedb (id, folder, body);
             insert into pgcasbin.rule_topk__g2 (member, role) select id::text, 'f' || folder from item;
             insert into pgcasbin.rule_topk__p (sub, obj, act)
               select 'u50', 'f' || f, 'read' from generate_series(0, 49) f union all
               select 'u10', 'f' || f, 'read' from generate_series(0, 9) f union all
               select 'u1', 'f7', 'read' union all
               select 'o' || u, 'f' || (u * 7 + j * 13) % 100, 'read'
               from generate_series(1, 2000) u, generate_series(1, 5) j union all
               select 'u01', i::text, 'read' from generate_series(1001, 1010) i;
             analyze item;
             analyze pgcasbin.rule_topk__p, pgcasbin.rule_topk__g2;
             analyze pgcasbin._role_closure_topk__g, pgcasbin._role_closure_topk__g2;"
        ))
        .unwrap();
    }

    /// The 10 best matches of `w7 w8` that `user` may read; a generic plan takes the user as a
    /// parameter.
    fn bm25_topk(b: &mut Bencher, user: &str, generic: bool) {
        bm25_items();
        let (sub, types, args) = if generic {
            Spi::run("set plan_cache_mode = force_generic_plan").unwrap();
            (
                "$1".to_owned(),
                vec![PgOid::from(pg_sys::TEXTOID)],
                vec![user.into()],
            )
        } else {
            (format!("'{user}'"), vec![], vec![])
        };
        let stmt = prepare(
            &format!(
                "select id from item \
                 where body ||| 'w7 w8' and pgcasbin.enforce(array[{sub}, item.id::text, 'read'], 'topk') \
                 order by pdb.score(id) desc, id limit 10"
            ),
            &types,
        );
        b.iter(move || {
            let n = Spi::connect(|client| client.select(&stmt, None, &args).map(|t| t.len()));
            assert!(n.unwrap() > 0);
        });
    }

    bench! {
        fn bm25_topk_50pct_10k_items(b) {
            bm25_topk(b, "u50", false);
        }

        fn bm25_topk_10pct_10k_items(b) {
            bm25_topk(b, "u10", false);
        }

        fn bm25_topk_1pct_10k_items(b) {
            bm25_topk(b, "u1", false);
        }

        fn bm25_topk_01pct_10k_items(b) {
            bm25_topk(b, "u01", false);
        }

        fn bm25_topk_generic_50pct_10k_items(b) {
            bm25_topk(b, "u50", true);
        }

        fn bm25_topk_generic_01pct_10k_items(b) {
            bm25_topk(b, "u01", true);
        }
    }

    /// `items` with a random vector each and a pgvector HNSW index, which keeps reading until the
    /// query has its rows.
    fn vector_items() {
        Spi::run(&format!(
            "create extension if not exists vector;
             set local hnsw.iterative_scan = relaxed_order;
             select pgcasbin.create_model($m${MODEL}$m$, 'topk');
             select setseed(0.5);
             create table item (id text primary key, folder int, emb public.vector(8));
             insert into item select 'i' || i, i % 100,
               array(select random() from generate_series(1, 8) where i > 0)::real[]::public.vector
             from generate_series(1, 10000) i;
             create index on item using hnsw (emb public.vector_l2_ops);
             insert into pgcasbin.rule_topk__g2 (member, role) select id, 'f' || folder from item;
             insert into pgcasbin.rule_topk__p (sub, obj, act)
               select 'u50', 'f' || f, 'read' from generate_series(0, 49) f union all
               select 'u10', 'f' || f, 'read' from generate_series(0, 9) f union all
               select 'u1', 'f7', 'read' union all
               select 'o' || u, 'f' || (u * 7 + j * 13) % 100, 'read'
               from generate_series(1, 2000) u, generate_series(1, 5) j union all
               select 'u01', 'i' || i, 'read' from generate_series(1001, 1010) i;
             analyze item;
             analyze pgcasbin.rule_topk__p, pgcasbin.rule_topk__g2;
             analyze pgcasbin._role_closure_topk__g, pgcasbin._role_closure_topk__g2;"
        ))
        .unwrap();
    }

    /// The 10 items nearest to a vector that `user` may read; a generic plan takes the user as a
    /// parameter.
    fn vector_topk(b: &mut Bencher, user: &str, generic: bool) {
        vector_items();
        let (sub, types, args) = if generic {
            Spi::run("set plan_cache_mode = force_generic_plan").unwrap();
            (
                "$1".to_owned(),
                vec![PgOid::from(pg_sys::TEXTOID)],
                vec![user.into()],
            )
        } else {
            (format!("'{user}'"), vec![], vec![])
        };
        let stmt = prepare(
            &format!(
                "select id from item \
                 where pgcasbin.enforce(array[{sub}, item.id, 'read'], 'topk') \
                 order by emb operator(public.<->) \
                   '[0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5]'::public.vector \
                 limit 10"
            ),
            &types,
        );
        b.iter(move || {
            let n = Spi::connect(|client| client.select(&stmt, None, &args).map(|t| t.len()));
            assert_eq!(n.unwrap(), 10);
        });
    }

    bench! {
        fn vector_topk_50pct_10k_items(b) {
            vector_topk(b, "u50", false);
        }

        fn vector_topk_10pct_10k_items(b) {
            vector_topk(b, "u10", false);
        }

        fn vector_topk_1pct_10k_items(b) {
            vector_topk(b, "u1", false);
        }

        fn vector_topk_01pct_10k_items(b) {
            vector_topk(b, "u01", false);
        }

        fn vector_topk_generic_50pct_10k_items(b) {
            vector_topk(b, "u50", true);
        }

        fn vector_topk_generic_01pct_10k_items(b) {
            vector_topk(b, "u01", true);
        }
    }
}
