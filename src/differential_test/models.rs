//! Model lifecycle: creating, re-creating, caching and rejecting models.

use pgrx::prelude::*;

#[pg_schema]
mod tests {
    use super::super::*;

    /// With room for one compiled model, sessions recompile models as they alternate.
    #[pg_test]
    fn model_cache_size_bounds_compiled_models() {
        assert_eq!(
            Spi::get_one::<String>("show pgcasbin.model_cache_size").unwrap(),
            Some("64".into())
        );
        setup("cache_a", ACL, "p, alice, data, read");
        setup("cache_b", ACL, "p, bob, data, read");
        Spi::run("set pgcasbin.model_cache_size = 1").unwrap();
        for _ in 0..2 {
            assert!(pg_enforce("cache_a", &["alice", "data", "read"]));
            assert!(pg_enforce("cache_b", &["bob", "data", "read"]));
            assert!(!pg_enforce("cache_b", &["alice", "data", "read"]));
        }
    }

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
}
