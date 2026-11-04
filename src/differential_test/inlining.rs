//! The planner hook's inlining of pgcasbin.enforce.

use pgrx::prelude::*;

#[pg_schema]
mod tests {
    use super::super::*;

    /// A request from a column is inlined as its elements, from any lower bound; NULL and NULL
    /// fields deny as the function call does.
    #[pg_test]
    fn enforce_inlines_requests_from_columns() {
        setup("cols", RBAC, "p, reader, data, read\ng, alice, reader");
        Spi::run("create table cols_requests (id int, r text[])").unwrap();
        Spi::run(
            "insert into cols_requests values \
             (1, array['alice', 'data', 'read']), (2, array['bob', 'data', 'read']), \
             (3, array['alice', null, 'read']), (4, null), \
             (5, '[0:2]={alice,data,read}')",
        )
        .unwrap();
        let decisions = |model: &str| {
            texts(&format!(
                "select id || ':' || pgcasbin.enforce(r, {model}) from cols_requests order by id"
            ))
        };
        let inlined = decisions("'cols'");
        assert_eq!(inlined, decisions("'cols' || ''"));
        assert_eq!(
            inlined,
            ["1:true", "2:false", "3:false", "4:false", "5:true"]
        );
        let plan = texts(
            "explain (costs off) select id from cols_requests where pgcasbin.enforce(r, 'cols')",
        )
        .join("\n");
        assert!(plan.contains("rule_cols__p"), "{plan}");
    }

    #[pg_test]
    #[should_panic(expected = "a request must be a one-dimensional array")]
    fn enforce_rejects_multidimensional_requests() {
        setup("cols2d", RBAC, "p, reader, data, read");
        texts("select pgcasbin.enforce(array[['alice', 'data', 'read']], 'cols2d' || '')::text");
    }

    #[pg_test]
    #[should_panic(expected = "expects 3 request fields, got 2")]
    fn enforce_inlined_from_column_rejects_wrong_length() {
        setup("colsx", RBAC, "p, reader, data, read");
        Spi::run("create table colsx_requests (r text[])").unwrap();
        Spi::run("insert into colsx_requests values (array['alice', 'data'])").unwrap();
        texts("select pgcasbin.enforce(r, 'colsx')::text from colsx_requests");
    }

    #[pg_test]
    fn enforce_is_inlined_as_a_join() {
        setup(
            "inl",
            RBAC_DOM,
            "p, reader, d1, folder, read, allow\np, alice, d1, secret, read, deny\n\
             g, alice, reader, d1\ng2, doc1, folder\ng2, secret, folder",
        );
        Spi::run(
            "create table inl_docs as select 'doc' || g as id from generate_series(1, 1000) g",
        )
        .unwrap();
        Spi::run("insert into inl_docs values ('secret'), ('folder')").unwrap();
        Spi::run("analyze inl_docs").unwrap();
        let q = "select id from inl_docs d where pgcasbin.enforce(array['alice', 'd1', d.id, 'read'], 'inl') order by id";
        let plan = texts(&format!("explain (costs off) {q}")).join("\n");
        assert!(
            !plan.contains("pgcasbin.enforce")
                && plan.contains("Semi Join")
                && plan.contains("Anti Join"),
            "{plan}"
        );
        let called = q.replace("'inl')", "'inl' || '')");
        assert!(
            texts(&format!("explain (costs off) {called}"))
                .join("\n")
                .contains("pgcasbin.enforce")
        );
        assert_eq!(texts(q), ["doc1", "folder"]);
        assert_eq!(texts(q), texts(&called));
    }

    #[pg_test]
    fn runs_in_parallel_workers() {
        setup("par", RBAC, "p, reader, data, read\ng, alice, reader");
        Spi::run("create table par_docs as select g as id from generate_series(1, 1000) g")
            .unwrap();
        Spi::run("set local debug_parallel_query = on").unwrap();
        let n: i64 = Spi::get_one(
            "select count(*) from par_docs where pgcasbin.enforce(array['alice', 'data', 'read'], 'par')",
        )
        .unwrap()
        .unwrap();
        assert_eq!(n, 1000);
    }

    #[pg_test]
    fn null_request_field_is_denied() {
        setup("nul", ACL, "p, alice, data1, read");
        let v: Option<bool> =
            Spi::get_one("select pgcasbin.enforce(array['alice', null, 'read'], 'nul')").unwrap();
        assert_eq!(v, Some(false));
    }

    #[pg_test]
    fn recreated_enforce_is_still_inlined() {
        setup("ext", ACL, "p, alice, data, read");
        let plan = || {
            texts(
                "explain (costs off) select pgcasbin.enforce(array['alice', 'data', 'read'], 'ext')",
            )
            .join("\n")
        };
        assert!(plan().contains("rule_ext__p"));
        Spi::run(
            "alter extension pg_casbin drop function pgcasbin.enforce; \
             drop function pgcasbin.enforce; \
             create function pgcasbin.enforce(text[], text default 'default', text default '', \
             text default '', text default '', text default '', text default '') returns bool \
             stable language c as '$libdir/pg_casbin', 'enforce_wrapper'",
        )
        .unwrap();
        let plan = plan();
        assert!(plan.contains("rule_ext__p"), "{plan}");
    }

    #[pg_test]
    fn enforce_inlined_inside_function_call() {
        setup("nested", ACL, "p, alice, data, read");
        let plan = texts(
            "explain (costs off) \
             select pg_catalog.booleq(pgcasbin.enforce(array['alice', 'data', 'read'], 'nested'), true)",
        )
        .join("\n");
        assert!(plan.contains("rule_nested__p"), "{plan}");
    }
}
