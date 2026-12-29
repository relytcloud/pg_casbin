//! Model lifecycle and rule tables: creating, caching and rejecting models, the rule tables'
//! views, privileges and has_link.

use pgrx::prelude::*;

#[pg_schema]
mod tests {
    use super::super::*;

    #[pg_test]
    #[should_panic(expected = "myFunc() is not supported")]
    fn unsupported_matcher_is_rejected() {
        Spi::run(&format!(
            "select pgcasbin.create_model($c${conf}$c$, 'bad')",
            conf = ACL.replace("r.obj == p.obj", "myFunc(r.obj, p.obj)")
        ))
        .unwrap();
    }

    /// Re-creating a model under the same name replaces this backend's cached copy.
    #[pg_test]
    fn recreated_model_replaces_cached_one() {
        setup("swap", ACL, "p, alice, data, read");
        assert!(pg_enforce("swap", &["alice", "data", "read"]));
        Spi::run("select pgcasbin.drop_model('swap')").unwrap();
        setup(
            "swap",
            RBAC,
            "p, reader, data, read\ng, alice, reader\ng, bob, writer",
        );
        // The ACL model would deny alice (no rule of her own); RBAC allows her role's rule.
        assert!(pg_enforce("swap", &["alice", "data", "read"]));
        assert!(!pg_enforce("swap", &["bob", "data", "read"]));
    }

    /// The upgrade to 0.5.4 makes a text priority a bigint, '' the last one, and keeps the views.
    #[pg_test]
    fn upgrade_retypes_priority() {
        setup(
            "retyped",
            TENANT,
            "p, alice, t1, doc:a, read, deny, 2\np, alice, t1, doc:*, read, allow",
        );
        Spi::run(
            "drop view pgcasbin.rule, pgcasbin.rule_retyped;
             alter table pgcasbin.rule_retyped__p alter priority drop default,
               alter priority type text
                 using coalesce(nullif(priority, 9223372036854775807)::text, ''),
               alter priority set default '';
             create function pgcasbin.retype_priority_0_5_3_to_0_5_4(model text) returns void
               language c as 'pg_casbin', 'retype_priority_0_5_3_to_0_5_4_wrapper';
             select pgcasbin.retype_priority_0_5_3_to_0_5_4('retyped');
             insert into pgcasbin.rule_retyped__p (sub, tenant, obj, act, eft)
               values ('alice', 't1', 'doc:b', 'read', 'deny');",
        )
        .unwrap();
        assert_eq!(
            texts(
                "select concat_ws(' ', obj, priority, pg_typeof(priority))
                 from pgcasbin.rule_retyped__p order by id"
            ),
            [
                "doc:a 2 bigint",
                "doc:* 9223372036854775807 bigint",
                "doc:b 9223372036854775807 bigint"
            ]
        );
        assert_eq!(
            texts(
                "select v5 from pgcasbin.rule where model = 'retyped' and ptype = 'p' order by id"
            ),
            ["2", "9223372036854775807", "9223372036854775807"]
        );
        assert!(!pg_enforce("retyped", &["alice", "t1", "doc:a", "read"]));
        assert!(pg_enforce("retyped", &["alice", "t1", "doc:b", "read"]));
    }

    #[pg_test]
    fn default_model() {
        Spi::run(&format!("select pgcasbin.create_model($c${ACL}$c$)")).unwrap();
        Spi::run("insert into pgcasbin.rule_default__p values (default, 'alice', 'data1', 'read')")
            .unwrap();
        assert_eq!(
            Spi::get_one::<bool>("select pgcasbin.enforce(array['alice', 'data1', 'read'])")
                .unwrap(),
            Some(true)
        );
        Spi::run("select pgcasbin.drop_model('default')").unwrap();
        assert_eq!(
            Spi::get_one::<i64>("select count(*) from pg_class where relname like 'rule_default%'")
                .unwrap(),
            Some(0)
        );
    }

    #[pg_test]
    fn callers_need_no_table_privileges() {
        setup("priv", RBAC, "p, reader, data, read\ng, alice, reader");
        Spi::run("create role casbin_tester").unwrap();
        Spi::run("set local role casbin_tester").unwrap();
        assert!(pg_enforce("priv", &["alice", "data", "read"]));
        assert!(
            Spi::get_one::<bool>("select has_table_privilege('pgcasbin.rule_priv__p', 'select')")
                .unwrap()
                == Some(false)
        );
        Spi::run("reset role").unwrap();
    }

    /// The views show every rule in Casbin's SQL adapter layout, in insertion order.
    #[pg_test]
    fn views_show_rules_in_adapter_layout() {
        setup(
            "view1",
            RBAC_DOM,
            "p, admin, d1, data, read, allow\ng, alice, admin, d1\ng2, data, all",
        );
        setup("view2", RBAC, "p, reader, data, read");
        let rows = |columns: &str, from: &str| {
            texts(&format!(
                "select concat_ws(',', {columns}) from {from} order by id"
            ))
        };
        assert_eq!(
            rows("ptype, v0, v1, v2, v3, v4, v5", "pgcasbin.rule_view1"),
            [
                "p,admin,d1,data,read,allow,",
                "g,alice,admin,d1,,,",
                "g2,data,all,,,,"
            ]
        );
        assert_eq!(
            rows(
                "model, ptype, v0, v1, v2",
                "pgcasbin.rule where model like 'view%'"
            ),
            [
                "view1,p,admin,d1,data",
                "view1,g,alice,admin,d1",
                "view1,g2,data,all,",
                "view2,p,reader,data,read"
            ]
        );
        // Dropping a model drops its tables and leaves the other models in pgcasbin.rule.
        Spi::run("select pgcasbin.drop_model('view1')").unwrap();
        assert_eq!(
            rows("model, ptype", "pgcasbin.rule where model like 'view%'"),
            ["view2,p"]
        );
        assert!(!bools(
            "select exists (select from pg_class where relname like 'rule\\_view1%')"
        ));
        Spi::run("select pgcasbin.drop_model('view2')").unwrap();
    }

    #[pg_test]
    #[should_panic(expected = "cannot insert into view \"rule_ro\"")]
    fn views_are_read_only() {
        setup("ro", RBAC, "");
        Spi::run("insert into pgcasbin.rule_ro (ptype, v0, v1, v2) values ('p', 'a', 'b', 'c')")
            .unwrap();
    }

    /// refresh_model re-creates the indexes it suggests and keeps the user's.
    #[pg_test]
    fn refresh_keeps_user_indexes() {
        setup("idx", RBAC, "p, reader, data, read");
        Spi::run("create index mine on pgcasbin.rule_idx__p (act)").unwrap();
        let indexes = || {
            texts(
                "select indexrelid::regclass::text from pg_index \
                 where indrelid = 'pgcasbin.rule_idx__p'::regclass order by 1",
            )
        };
        let before = indexes();
        assert!(before.iter().any(|t| t == "pgcasbin.mine"), "{before:?}");
        assert!(
            before.iter().any(|t| t == "pgcasbin.rule_idx__p_casbin1"),
            "{before:?}"
        );
        Spi::run("select pgcasbin.refresh_model('idx')").unwrap();
        assert_eq!(indexes(), before);
    }

    #[pg_test]
    fn has_link_reaches_roles_through_links() {
        setup_with(
            "hl",
            TENANT,
            "g, user_b, ag::pkg_manage, t1\ng, ag::pkg_manage, ag::pkg_write, *\ng, ag::pkg_write, ag::pkg_read, *",
            Some("*"),
        );
        assert!(bools(
            "select pgcasbin.has_link('user_b', 'ag::pkg_read', 't1', model => 'hl')"
        ));
        assert!(!bools(
            "select pgcasbin.has_link('user_b', 'ag::pkg_read', 't2', model => 'hl')"
        ));
        assert!(bools(
            "select pgcasbin.has_link('nobody', 'nobody', model => 'hl')"
        ));
    }

    /// Extra columns are the user's: enforce does not read them, and they are not part of a
    /// rule's identity.
    #[pg_test]
    fn extra_columns_are_stored_with_rules() {
        let conf = RBAC.replace(
            "g = _, _\n",
            "g = _, _\n#[pg_casbin.extra_columns] product text not null, at timestamptz default now()\n",
        );
        setup("extra", &conf, "p, reader, data, read");
        Spi::run("insert into pgcasbin.rule_extra__g (member, role, product) values ('alice', 'reader', 'kb')")
            .unwrap();
        assert!(pg_enforce("extra", &["alice", "data", "read"]));
        assert!(bools(
            "select at is not null from pgcasbin.rule_extra__g where product = 'kb'"
        ));
        assert_eq!(
            texts(
                "select concat_ws(',', ptype, v0, v1) from pgcasbin.rule_extra where ptype = 'g'"
            ),
            ["g,alice,reader"]
        );
        // The same rule with other extra columns is the same rule.
        Spi::run(
            "insert into pgcasbin.rule_extra__g (member, role, product) values ('alice', 'reader', 'other') \
             on conflict do nothing",
        )
        .unwrap();
        assert_eq!(texts("select product from pgcasbin.rule_extra__g"), ["kb"]);
    }

    #[pg_test]
    #[should_panic(expected = "extra columns of g must be column definitions only")]
    fn extra_columns_take_column_definitions_only() {
        let conf = RBAC.replace(
            "g = _, _\n",
            "g = _, _\n#[pg_casbin.extra_columns] product text) inherits (pgcasbin.model\n",
        );
        setup("extrabad", &conf, "");
    }

    #[pg_test]
    #[should_panic(expected = "extra columns of g must be column definitions only")]
    fn extra_columns_are_one_statement() {
        let conf = RBAC.replace(
            "g = _, _\n",
            "g = _, _\n#[pg_casbin.extra_columns] product text); drop table pgcasbin.model; --\n",
        );
        setup("extrainj", &conf, "");
    }

    #[pg_test]
    #[should_panic(expected = "specified more than once")]
    fn extra_columns_are_not_fields() {
        let conf = RBAC.replace(
            "p = sub, obj, act\n",
            "p = sub, obj, act\n#[pg_casbin.extra_columns] sub text\n",
        );
        setup("extradup", &conf, "");
    }
}
