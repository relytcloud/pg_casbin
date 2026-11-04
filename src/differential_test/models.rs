//! Model lifecycle: creating, re-creating, caching and rejecting models.

use pgrx::prelude::*;

#[pg_schema]
mod tests {
    use super::super::*;

    #[pg_test]
    #[should_panic(expected = "myFunc() is not supported")]
    fn unsupported_matcher_is_rejected() {
        Spi::run(&format!(
            "select pgcasbin.create_model($c${}$c$, 'bad')",
            ACL.replace("r.obj == p.obj", "myFunc(r.obj, p.obj)")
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

    #[pg_test]
    fn default_model() {
        Spi::run(&format!("select pgcasbin.create_model($c${ACL}$c$)")).unwrap();
        Spi::run("select pgcasbin.add_policy(array['alice', 'data1', 'read'])").unwrap();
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
}
