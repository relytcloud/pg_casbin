//! pgcasbin.enforce() wrapped in a function of the application that checks the session's role,
//! `i_can_do(obj, act)`, against the call written out (`udf_direct_`): the 10 best-scored of
//! 10000 documents in 100 folders (g2) that a role reading 50% or 0.1% of them may read, among
//! 2000 other users reading 5 folders each. The wrapper is an SQL function (`udf_sql_`), also as
//! the table's row-level security policy (`udf_policy_`), or a PL/pgSQL one (`udf_plpgsql_`).
//! `udf_name_array_` writes the call out with `current_user` not cast to text, which makes the
//! request an array of `name` cast to `text[]`.

use pgrx::prelude::*;

#[pg_schema]
mod benches {
    use super::super::*;

    /// udf_u50 reads 50 folders and udf_u01 10 documents. The session becomes `role`.
    fn docs(role: &str) {
        folder_docs("udf", "doc", 'd', &[("udf_u50", 0..=49)], "udf_u01");
        Spi::run(&format!(
            "create function pg_temp.i_can_do(obj text, act text) returns bool language sql stable
               return pgcasbin.enforce(array[current_user::text, obj, act], 'udf');
             create function pg_temp.i_can_do_plpgsql(obj text, act text) returns bool
               language plpgsql stable as $f$
             begin
               return pgcasbin.enforce(array[current_user::text, obj, act], 'udf');
             end
             $f$;
             create role udf_u50;
             create role udf_u01;
             grant select on doc to udf_u50, udf_u01;
             set local role {role};"
        ))
        .unwrap();
    }

    /// The 10 best-scored documents `role` may read by `check`, a qual on `doc`.
    fn topk(b: &mut Bencher, role: &str, check: &str) {
        docs(role);
        select_topk(b, &format!("where {check}"));
    }

    fn select_topk(b: &mut Bencher, where_clause: &str) {
        let stmt = prepare(
            &format!("select id from doc {where_clause} order by score limit 10"),
            &[],
        );
        b.iter(move || {
            let n = Spi::connect(|client| client.select(&stmt, None, &[]).map(|t| t.len()));
            assert_eq!(n.unwrap(), 10);
        });
    }

    const DIRECT: &str = "pgcasbin.enforce(array[current_user::text, doc.id, 'read'], 'udf')";
    const NAME_ARRAY: &str = "pgcasbin.enforce(array[current_user, doc.id, 'read'], 'udf')";
    const SQL: &str = "pg_temp.i_can_do(doc.id, 'read')";
    const PLPGSQL: &str = "pg_temp.i_can_do_plpgsql(doc.id, 'read')";

    /// `topk` with the SQL wrapper as the row-level security policy of `doc`.
    fn policy_topk(b: &mut Bencher, role: &str) {
        docs(role);
        Spi::run(&format!(
            "reset role;
             alter table doc enable row level security;
             create policy doc_read on doc for select using ({SQL});
             set local role {role};"
        ))
        .unwrap();
        select_topk(b, "");
    }

    bench! {
        fn udf_direct_topk_50pct_10k_docs(b) {
            topk(b, "udf_u50", DIRECT);
        }

        fn udf_direct_topk_01pct_10k_docs(b) {
            topk(b, "udf_u01", DIRECT);
        }

        fn udf_name_array_topk_01pct_10k_docs(b) {
            topk(b, "udf_u01", NAME_ARRAY);
        }

        fn udf_sql_topk_50pct_10k_docs(b) {
            topk(b, "udf_u50", SQL);
        }

        fn udf_sql_topk_01pct_10k_docs(b) {
            topk(b, "udf_u01", SQL);
        }

        fn udf_plpgsql_topk_50pct_10k_docs(b) {
            topk(b, "udf_u50", PLPGSQL);
        }

        fn udf_plpgsql_topk_01pct_10k_docs(b) {
            topk(b, "udf_u01", PLPGSQL);
        }

        fn udf_policy_topk_50pct_10k_docs(b) {
            policy_topk(b, "udf_u50");
        }

        fn udf_policy_topk_01pct_10k_docs(b) {
            policy_topk(b, "udf_u01");
        }
    }
}
