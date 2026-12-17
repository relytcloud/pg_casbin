//! Recall over the chunks of the documents a user may read, as a retrieval service filters them:
//! 10000 chunks of 2000 documents in a dataset, the checked object a prefix before the chunk's
//! document column, and two checks per chunk, grants (`p`) and boundaries (`p2`), both decided by
//! priority. Grants name a document, every document (`doc:*`) or, through the request's parent,
//! the dataset. Users: `few10` and `few1k` are granted 10 and 1000 documents one by one, `owner`
//! all of them by a wildcard, `project` the dataset, `deny100` the dataset but for 100 documents,
//! and `boundary` is an owner whose boundary denies 50; among 500 other users granted 20
//! documents each and 1000 other tenants.
//!
//! `scan` ranks by an expression no index orders, as an exact vector search does, `bm25` by a
//! ParadeDB (pg_search) BM25 score, `check` decides requests without a table to filter,
//! `plan` plans the `scan` statement without running it, and `count` counts every chunk a user
//! may read.

use pgrx::prelude::*;

#[pg_schema]
mod benches {
    use super::super::*;

    const MODEL: &str = r#"
[request_definition]
r = sub, tenant, obj, act, parent
r2 = sub, tenant, obj, act, parent
[policy_definition]
p = sub, tenant, obj, act, eft, priority
p2 = sub, tenant, obj, act, eft, priority
[role_definition]
g = _, _, _
g2 = _, _, _
g3 = _, _, _
[policy_effect]
e = priority(p.eft) || deny
e2 = priority(p.eft) || deny
[matchers]
m = (p.tenant == r.tenant || p.tenant == "*") && g(r.sub, p.sub, r.tenant) && (r.act == p.act || p.act == "*" || g3(r.act, p.act, r.tenant)) && (keyMatch(r.obj, p.obj) || g2(r.obj, p.obj, r.tenant) || (r.parent != "" && g2(r.parent, p.obj, r.tenant)))
m2 = (p2.tenant == r2.tenant || p2.tenant == "*") && (p2.sub == "*" || g(r2.sub, p2.sub, r2.tenant)) && (r2.act == p2.act || p2.act == "*" || g3(r2.act, p2.act, r2.tenant)) && (keyMatch(r2.obj, p2.obj) || g2(r2.obj, p2.obj, r2.tenant) || (r2.parent != "" && g2(r2.parent, p2.obj, r2.tenant)))
"#;

    /// Both checks of `obj`, an SQL expression, for `user`.
    fn checks(user: &str, obj: &str) -> String {
        let request =
            format!("array['user:{user}', 't1', {obj}, 'doc:read', 'project:t1:d1'], 'recall'");
        format!("pgcasbin.enforce({request}) and pgcasbin.enforce({request}, '2')")
    }

    /// Both checks of a chunk's document for `user`.
    fn chunk_checks(user: &str) -> String {
        checks(user, "'doc:t1:' || chunk.doc")
    }

    /// The rules of tenant t1 and of the other tenants.
    fn rules() {
        Spi::run(&format!(
            "select pgcasbin.create_model($m${MODEL}$m$, 'recall', role_domain_wildcard => '*');
             insert into pgcasbin.rule_recall__p (sub, tenant, obj, act, eft, priority)
               select 'policy:owner', '*', 'doc:*', 'doc:read', 'allow', '21' union all
               select 'policy:admin', '*', 'doc:*', 'doc:read', 'allow', '61' union all
               select 'policy:member', '*', 'project:*', 'project:read', 'allow', '201' union all
               select 'policy:user.few10', 't1', 'doc:t1:doc' || i, 'doc:read', 'allow', '201'
               from generate_series(1, 10) i union all
               select 'policy:group.few1k', 't1', 'doc:t1:doc' || i, 'doc:read', 'allow', '201'
               from generate_series(1001, 2000) i union all
               select 'policy:user.' || u, 't1', 'project:t1:d1', 'doc:read', 'allow', '201'
               from unnest(array['project', 'deny100']) u union all
               select 'policy:user.deny100', 't1', 'doc:t1:doc' || i, 'doc:read', 'deny', '200'
               from generate_series(101, 200) i union all
               select 'policy:user.o' || u, 't1', 'doc:t1:doc' || (u * 7 + j * 13) % 2000,
                 'doc:read', 'allow', '201'
               from generate_series(1, 500) u, generate_series(1, 20) j union all
               select 'policy:user.x' || t, 'x' || t, 'doc:x' || t || ':doc1', 'doc:read',
                 'allow', '101'
               from generate_series(1, 1000) t;
             insert into pgcasbin.rule_recall__p2 (sub, tenant, obj, act, eft, priority)
               select '*', '*', '*', '*', 'allow', '1999999' union all
               select 'boundary:b50', 't1', 'doc:t1:doc' || i, 'doc:read', 'deny', '24'
               from generate_series(201, 250) i union all
               select 'boundary:x' || t, 'x' || t, 'project:*', 'project:create', 'deny', '24'
               from generate_series(1, 50) t;
             insert into pgcasbin.rule_recall__g3 (member, role, dom)
               values ('doc:read', 'pkg:doc_read', '*'), ('project:read', 'pkg:project_read', '*');
             insert into pgcasbin.rule_recall__g (member, role, dom)
               select 'group:' || r, 'policy:' || r, t
               from unnest(array['owner', 'admin', 'member']) r,
                 (select 't1' union all select 'x' || t from generate_series(1, 1000) t) t(t)
               union all
               select 'user:x' || t, r, 'x' || t
               from generate_series(1, 1000) t,
                 lateral unnest(array['group:owner', 'policy:user.x' || t]) r
               union all
               select 'user:' || u, 'group:member', 't1'
               from unnest(array['few10', 'few1k', 'owner', 'project', 'deny100', 'boundary']) u
               union all
               select 'user:' || u, 'policy:user.' || u, 't1'
               from unnest(array['few10', 'project', 'deny100']) u union all
               select 'user:o' || u, r, 't1'
               from generate_series(1, 500) u,
                 lateral unnest(array['group:member', 'policy:user.o' || u]) r
               union all
               values ('user:few1k', 'group:few1k', 't1'),
                 ('group:few1k', 'policy:group.few1k', 't1'),
                 ('user:owner', 'group:owner', 't1'),
                 ('user:boundary', 'group:owner', 't1'),
                 ('user:boundary', 'boundary:b50', 't1');
             analyze pgcasbin.rule_recall__p, pgcasbin.rule_recall__p2, pgcasbin.rule_recall__g,
               pgcasbin.rule_recall__g3;
             analyze pgcasbin._role_closure_recall__g, pgcasbin._role_closure_recall__g2,
               pgcasbin._role_closure_recall__g3;"
        ))
        .unwrap();
    }

    /// 5 chunks per document of dataset d1, and as many chunks of other datasets; each has 5 to
    /// 24 of 50 words, of which about 44% match `w7 w8`.
    fn chunks() {
        rules();
        Spi::run(
            "select setseed(0.5);
             create table chunk (id int primary key, dataset text not null, doc text not null,
               score float8, body text);
             insert into chunk
             select i, case when i <= 10000 then 'd1' else 'd' || i % 10 + 2 end,
               'doc' || i % 2000 + case when i <= 10000 then 0 else 2000 end, random(),
               (select string_agg('w' || floor(random() * 50)::int, ' ')
                from generate_series(1, 5 + i % 20))
             from generate_series(1, 20000) i;
             create index on chunk (dataset);
             create index on chunk (doc);
             analyze chunk;",
        )
        .unwrap();
    }

    /// Runs `query`, planned once, expecting `rows` rows.
    fn run(b: &mut Bencher, query: &str, rows: usize) {
        let stmt = prepare(query, &[]);
        b.iter(move || {
            let n = Spi::connect(|client| client.select(&stmt, None, &[]).map(|t| t.len()));
            assert_eq!(n.unwrap(), rows);
        });
    }

    /// The 10 chunks of dataset d1 that `user` may read whose score is nearest 0.5.
    fn scan_query(user: &str) -> String {
        format!(
            "select id from chunk where dataset = 'd1' and {checks} \
             order by abs(score - 0.5), id limit 10",
            checks = chunk_checks(user)
        )
    }

    fn scan(b: &mut Bencher, user: &str) {
        chunks();
        run(b, &scan_query(user), 10);
    }

    bench! {
        fn recall_scan_few10(b) {
            scan(b, "few10");
        }

        fn recall_scan_few1k(b) {
            scan(b, "few1k");
        }

        fn recall_scan_owner(b) {
            scan(b, "owner");
        }

        fn recall_scan_project(b) {
            scan(b, "project");
        }

        fn recall_scan_deny100(b) {
            scan(b, "deny100");
        }

        fn recall_scan_boundary(b) {
            scan(b, "boundary");
        }

        /// Every chunk of the dataset checked, for a user with too many grants to list.
        fn recall_count_few1k(b) {
            chunks();
            let query = format!(
                "select count(*) from chunk where dataset = 'd1' and {checks}",
                checks = chunk_checks("few1k")
            );
            run(b, &query, 1);
        }

        /// Planning alone.
        fn recall_plan_few10(b) {
            chunks();
            let explain = format!("explain {query}", query = scan_query("few10"));
            b.iter(move || Spi::run(&explain).unwrap());
        }

        fn recall_plan_owner(b) {
            chunks();
            let explain = format!("explain {query}", query = scan_query("owner"));
            b.iter(move || Spi::run(&explain).unwrap());
        }
    }

    /// The 10 best matches of `w7 w8` in dataset d1 that `user` may read. The search is a
    /// parameter, as an application sends it.
    fn bm25(b: &mut Bencher, user: &str) {
        chunks();
        Spi::run(
            "create extension if not exists pg_search cascade;
             create index on chunk using paradedb (id, dataset, doc, body);",
        )
        .unwrap();
        let stmt = prepare(
            &format!(
                "select id from chunk where body ||| $1 and dataset = 'd1' and {checks} \
                 order by pdb.score(id) desc, id limit 10",
                checks = chunk_checks(user)
            ),
            &[PgOid::from(pg_sys::TEXTOID)],
        );
        let args = ["w7 w8".into()];
        b.iter(move || {
            let n = Spi::connect(|client| client.select(&stmt, None, &args).map(|t| t.len()));
            assert_eq!(n.unwrap(), 10);
        });
    }

    bench! {
        fn recall_bm25_few10(b) {
            bm25(b, "few10");
        }

        fn recall_bm25_owner(b) {
            bm25(b, "owner");
        }

        fn recall_bm25_deny100(b) {
            bm25(b, "deny100");
        }

        fn recall_bm25_boundary(b) {
            bm25(b, "boundary");
        }

        /// 100 documents checked in one statement for a user with 1000 grants.
        fn recall_check_batch_few1k(b) {
            rules();
            let query = format!(
                "select i from generate_series(1001, 1100) i where {checks}",
                checks = checks("few1k", "'doc:t1:doc' || i")
            );
            run(b, &query, 100);
        }

        /// One document checked for a user with 1000 grants.
        fn recall_check_one_few1k(b) {
            rules();
            let query = format!(
                "select 1 where {checks}",
                checks = checks("few1k", "'doc:t1:doc1500'")
            );
            run(b, &query, 1);
        }
    }
}
