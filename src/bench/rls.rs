//! pgcasbin.enforce() as a row-level security policy, against the same call written in WHERE
//! (`rls_where_`): 10000 documents in 100 folders (g2), read by a role without privileges on the
//! rule tables, the subject taken from a setting of the session. Subjects read 50%, 1% and 0.1% of
//! the documents, among 2000 other users reading 5 folders each. `topk` takes the 10 best-scored
//! visible documents, `lookup` one visible document by key, and `list` reads all the visible ones.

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

    const ENFORCE: &str =
        "pgcasbin.enforce(array[current_setting('app.subject'), doc.id, 'read'], 'rls')";

    /// Where the check of a statement on `doc` is written.
    #[derive(Clone, Copy)]
    enum CheckIn {
        Policy,
        Where,
    }

    /// u50 and u1 read 50 folders and 1 folder; u01 reads 10 documents. The session becomes
    /// `subject`, as a role that `doc`'s policy applies to if the check is in the policy.
    fn docs(check_in: CheckIn, subject: &str) {
        let policy_stmts = match check_in {
            CheckIn::Policy => format!(
                "alter table doc enable row level security;
                 create policy doc_read on doc for select using ({ENFORCE});"
            ),
            CheckIn::Where => String::new(),
        };
        Spi::run(&format!(
            "select pgcasbin.create_model($m${MODEL}$m$, 'rls');
             select setseed(0.5);
             create temp table doc (id text primary key, folder int, score float8);
             insert into doc select 'd' || i, i % 100, random() from generate_series(1, 10000) i;
             create index on doc (score);
             insert into pgcasbin.rule_rls__g2 (member, role) select id, 'f' || folder from doc;
             insert into pgcasbin.rule_rls__p (sub, obj, act)
               select 'u50', 'f' || f, 'read' from generate_series(0, 49) f union all
               select 'u1', 'f7', 'read' union all
               select 'o' || u, 'f' || (u * 7 + j * 13) % 100, 'read'
               from generate_series(1, 2000) u, generate_series(1, 5) j union all
               select 'u01', 'd' || i, 'read' from generate_series(1001, 1010) i;
             analyze doc;
             analyze pgcasbin.rule_rls__p, pgcasbin.rule_rls__g2;
             analyze pgcasbin._role_closure_rls__g, pgcasbin._role_closure_rls__g2;
             {policy_stmts}
             create role rls_bench;
             grant select on doc to rls_bench;
             set local role rls_bench;
             set local app.subject = '{subject}';"
        ))
        .unwrap();
    }

    /// Runs `select {columns} from doc [where {where_clause}] {order_by_clause}` as `subject`,
    /// which returns `rows` rows, with the check in `check_in`.
    fn select(
        b: &mut Bencher,
        check_in: CheckIn,
        subject: &str,
        columns: &str,
        where_clause: Option<&str>,
        order_by_clause: &str,
        rows: usize,
    ) {
        docs(check_in, subject);
        let quals = match check_in {
            CheckIn::Policy => where_clause.into_iter().collect_vec(),
            CheckIn::Where => where_clause.into_iter().chain([ENFORCE]).collect_vec(),
        };
        let where_clause = if quals.is_empty() {
            String::new()
        } else {
            format!("where {quals}", quals = quals.iter().join(" and "))
        };
        let stmt = prepare(
            &format!("select {columns} from doc {where_clause} {order_by_clause}"),
            &[],
        );
        b.iter(move || {
            let n = Spi::connect(|client| client.select(&stmt, None, &[]).map(|t| t.len()));
            assert_eq!(n.unwrap(), rows);
        });
    }

    fn topk(b: &mut Bencher, check_in: CheckIn, subject: &str) {
        select(
            b,
            check_in,
            subject,
            "id",
            None,
            "order by score limit 10",
            10,
        );
    }

    /// d1007 is in folder f7, which every subject reads.
    fn lookup(b: &mut Bencher, check_in: CheckIn, subject: &str) {
        select(b, check_in, subject, "score", Some("id = 'd1007'"), "", 1);
    }

    fn list(b: &mut Bencher, check_in: CheckIn, subject: &str, visible: usize) {
        select(b, check_in, subject, "id", None, "", visible);
    }

    bench! {
        fn rls_policy_topk_50pct_10k_docs(b) {
            topk(b, CheckIn::Policy, "u50");
        }

        fn rls_where_topk_50pct_10k_docs(b) {
            topk(b, CheckIn::Where, "u50");
        }

        fn rls_policy_topk_1pct_10k_docs(b) {
            topk(b, CheckIn::Policy, "u1");
        }

        fn rls_where_topk_1pct_10k_docs(b) {
            topk(b, CheckIn::Where, "u1");
        }

        fn rls_policy_topk_01pct_10k_docs(b) {
            topk(b, CheckIn::Policy, "u01");
        }

        fn rls_where_topk_01pct_10k_docs(b) {
            topk(b, CheckIn::Where, "u01");
        }

        fn rls_policy_lookup_10k_docs(b) {
            lookup(b, CheckIn::Policy, "u1");
        }

        fn rls_where_lookup_10k_docs(b) {
            lookup(b, CheckIn::Where, "u1");
        }

        fn rls_policy_list_50pct_10k_docs(b) {
            list(b, CheckIn::Policy, "u50", 5000);
        }

        fn rls_where_list_50pct_10k_docs(b) {
            list(b, CheckIn::Where, "u50", 5000);
        }

        fn rls_policy_list_1pct_10k_docs(b) {
            list(b, CheckIn::Policy, "u1", 100);
        }

        fn rls_where_list_1pct_10k_docs(b) {
            list(b, CheckIn::Where, "u1", 100);
        }
    }
}
