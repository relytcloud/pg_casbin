//! The rule management API, its privileges and get_policy/get_role.

use pgrx::prelude::*;

#[pg_schema]
mod tests {
    use super::super::*;

    /// Fields a rule type does not define must stay empty, also when written directly.
    #[pg_test]
    #[should_panic(expected = "unused_fields_empty")]
    fn unused_rule_fields_must_stay_empty() {
        setup("unused", RBAC, "g, alice, reader");
        Spi::run("insert into pgcasbin.rule_unused__g (ptype, v0, v1, v2) values ('g', 'bob', 'reader', 'x')").unwrap();
    }

    #[pg_test]
    fn callers_need_no_table_privileges() {
        setup("priv", RBAC, "p, reader, data, read\ng, alice, reader");
        Spi::run("create role casbin_tester").unwrap();
        Spi::run("set local role casbin_tester").unwrap();
        assert!(pg_enforce("priv", &["alice", "data", "read"]));
        assert!(
            Spi::get_one::<bool>("select has_table_privilege('pgcasbin.rule', 'select')").unwrap()
                == Some(false)
        );
        Spi::run("reset role").unwrap();
    }

    /// Batch operations change all rules or none, as Casbin's AddPolicies/RemovePolicies.
    #[pg_test]
    fn management_api_is_all_or_nothing() {
        setup(
            "batch",
            RBAC,
            "p, reader, data, read\np, writer, data, write",
        );
        let count = || {
            Spi::get_one::<i64>("select count(*) from pgcasbin.rule where model = 'batch'")
                .unwrap()
                .unwrap()
        };
        // A batch that repeats a rule adds nothing.
        assert!(!bools(
            "select pgcasbin.add_policies(array[array['a', 'x', 'read'], array['a', 'x', 'read']], model => 'batch')"
        ));
        assert_eq!(count(), 2);
        // Removing a batch with one missing rule removes nothing.
        assert!(!bools(
            "select pgcasbin.remove_policies(array[array['reader', 'data', 'read'], array['nobody', 'x', 'y']], model => 'batch')"
        ));
        assert_eq!(count(), 2);
        // A rule listed twice is removed once.
        assert!(bools(
            "select pgcasbin.remove_policies(array[array['reader', 'data', 'read'], array['reader', 'data', 'read']], model => 'batch')"
        ));
        assert_eq!(count(), 1);
        // Updating fails if the new rule exists, the old one does not, or they are equal.
        assert!(bools(
            "select pgcasbin.add_policy(array['reader', 'data', 'read'], model => 'batch')"
        ));
        assert!(!bools(
            "select pgcasbin.update_policy(array['reader', 'data', 'read'], array['writer', 'data', 'write'], model => 'batch')"
        ));
        assert!(!bools(
            "select pgcasbin.update_policy(array['nobody', 'x', 'y'], array['a', 'b', 'c'], model => 'batch')"
        ));
        assert!(!bools(
            "select pgcasbin.update_policy(array['reader', 'data', 'read'], array['reader', 'data', 'read'], model => 'batch')"
        ));
        assert_eq!(count(), 2);
        // Empty batches succeed and change nothing, as in Casbin.
        assert!(bools(
            "select pgcasbin.add_policies(array[]::text[], model => 'batch')"
        ));
        assert!(bools(
            "select pgcasbin.remove_policies(array[]::text[], model => 'batch')"
        ));
        assert_eq!(count(), 2);
    }

    #[pg_test]
    fn management_api() {
        setup("mgmt", RBAC, "");
        assert!(bools(
            "select pgcasbin.add_policy(array['reader', 'data', 'read'], model => 'mgmt')"
        ));
        assert!(!bools(
            "select pgcasbin.add_policy(array['reader', 'data', 'read'], model => 'mgmt')"
        ));
        // AddPolicies adds nothing if any rule already exists.
        assert!(!bools(
            "select pgcasbin.add_policies(array[array['writer', 'data', 'write'], array['reader', 'data', 'read']], model => 'mgmt')"
        ));
        assert!(!bools(
            "select pgcasbin.has_policy(array['writer', 'data', 'write'], model => 'mgmt')"
        ));
        assert!(bools(
            "select pgcasbin.add_policies(array[array['writer', 'data', 'write'], array['writer', 'logs', 'write']], model => 'mgmt')"
        ));
        assert!(bools(
            "select pgcasbin.add_role(array['alice', 'writer'], model => 'mgmt')"
        ));
        assert!(pg_enforce("mgmt", &["alice", "data", "write"]));
        assert!(bools(
            "select pgcasbin.update_policy(array['writer', 'data', 'write'], array['writer', 'data', 'append'], model => 'mgmt')"
        ));
        assert!(!pg_enforce("mgmt", &["alice", "data", "write"]));
        assert!(pg_enforce("mgmt", &["alice", "data", "append"]));
        assert!(bools(
            "select pgcasbin.remove_filtered_policy(0, array['writer'], model => 'mgmt')"
        ));
        assert!(!bools(
            "select pgcasbin.remove_policy(array['nobody', 'x', 'y'], model => 'mgmt')"
        ));
        assert!(bools(
            "select pgcasbin.remove_role(array['alice', 'writer'], model => 'mgmt')"
        ));
        assert!(!bools(
            "select pgcasbin.has_role(array['alice', 'writer'], model => 'mgmt')"
        ));
        // '' in field_values matches any value.
        assert!(bools(
            "select pgcasbin.add_policies(array[array['bob', 'a', 'read'], array['bob', 'b', 'read'], array['bob', 'b', 'write']], model => 'mgmt')"
        ));
        assert!(bools(
            "select pgcasbin.remove_filtered_policy(0, array['bob', '', 'read'], model => 'mgmt')"
        ));
        assert_eq!(
            texts("select p::text from pgcasbin.get_policy('p', 'mgmt') p"),
            [
                r#"{"act": "read", "obj": "data", "sub": "reader"}"#,
                r#"{"act": "write", "obj": "b", "sub": "bob"}"#
            ]
        );
    }

    #[pg_test]
    fn has_link_and_get_role() {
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
        assert_eq!(
            texts(
                "select r::text from pgcasbin.get_role(model => 'hl') r where r->>'member' = 'user_b'"
            ),
            [r#"{"dom": "t1", "role": "ag::pkg_manage", "member": "user_b"}"#]
        );
        // A non-constant model skips the planner hook and runs the SQL function.
        assert_eq!(
            texts(
                "select r::text from pgcasbin.get_role(model => 'hl' || '') r where r->>'member' = 'user_b'"
            ),
            [r#"{"dom": "t1", "role": "ag::pkg_manage", "member": "user_b"}"#]
        );
    }

    #[pg_test]
    fn get_policy_filters_reach_rule_columns() {
        setup(
            "gp",
            RBAC_DOM,
            "p, admin, d1, data, read, allow\np, admin, d1, data, write, allow\np, admin, d2, data, read, allow\np, alice, d1, data, read, deny",
        );
        let q = "select p::text from pgcasbin.get_policy('p', 'gp') p \
                 where p->>'sub' = 'admin' and p @> '{\"dom\": \"d1\", \"act\": \"read\"}'";
        let plan = texts(&format!("explain (costs off) {q}")).join("\n");
        assert!(
            !plan.contains("Function Scan") && plan.contains("rule_gp__p"),
            "{plan}"
        );
        for cond in ["v0 = 'admin'", "v1 = 'd1'", "v3 = 'read'"] {
            assert!(plan.contains(cond), "missing {cond}:\n{plan}");
        }
        // Same rows as the plain SQL function, which a non-constant argument keeps.
        let plain = q.replace("'gp')", "'gp' || '')");
        assert!(
            texts(&format!("explain (costs off) {plain}"))
                .join("\n")
                .contains("jsonb_object")
        );
        assert_eq!(texts(q), texts(&plain));
        assert_eq!(
            texts(q),
            [r#"{"act": "read", "dom": "d1", "eft": "allow", "obj": "data", "sub": "admin"}"#]
        );
    }

    #[pg_test]
    #[should_panic(expected = "rule has no field \"suub\"")]
    fn get_policy_rejects_unknown_fields() {
        setup("gpx", RBAC, "p, reader, data, read");
        texts("select p::text from pgcasbin.get_policy('p', 'gpx') p where p->>'suub' = 'x'");
    }
}
