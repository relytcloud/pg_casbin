//! Enforce contexts: models with several request, policy, effect and matcher definitions.

use pgrx::prelude::*;

#[pg_schema]
mod tests {
    use super::super::*;

    const MULTIPLE: &str = "
[request_definition]
r = sub, obj, act
r2 = sub, obj
[policy_definition]
p = sub, obj, act
p2 = sub, obj
[role_definition]
g = _, _
[policy_effect]
e = some(where (p.eft == allow))
e2 = !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
m2 = g(r2.sub, p2.sub) && keyMatch(r2.obj, p2.obj)
m3 = r.sub == \"root\" || r.act == \"list\"
";

    /// Each enforce context, named by pgcasbin.enforce's arguments and by casbin-rs's
    /// EnforceContext, answers like casbin-rs.
    #[pg_test]
    fn enforce_contexts_match_casbin_rs() {
        let policy = "p, reader, doc1, read\np, alice, doc2, write\n\
                      p2, reader, /docs/*\np2, bob, /x\n\
                      g, alice, reader\ng, bob, reader";
        setup("multi", MULTIPLE, policy);
        let e = casbin(MULTIPLE, policy, false);
        let subs: &[&str] = &["alice", "bob", "root", "reader"];
        let objs: &[&str] = &["doc1", "doc2", "/docs/a", "/x"];
        let acts: &[&str] = &["read", "write", "list"];
        for (args, [r, p, effect, m]) in [
            ("", ["r", "p", "e", "m"]),
            (", '2'", ["r2", "p2", "e2", "m2"]),
            (", context => '2', e => 'e'", ["r2", "p2", "e", "m2"]),
            (", m => 'm3'", ["r", "p", "e", "m3"]),
            (", p => 'p2', m => 'm3'", ["r", "p2", "e", "m3"]),
            (", e => 'e2', m => 'm3'", ["r", "p", "e2", "m3"]),
        ] {
            let domains: &[&[&str]] = if r == "r2" {
                &[subs, objs]
            } else {
                &[subs, objs, acts]
            };
            for request in cartesian(domains) {
                let enforce_context = EnforceContext {
                    r_type: r.into(),
                    p_type: p.into(),
                    e_type: effect.into(),
                    m_type: m.into(),
                };
                let want = e
                    .enforce_with_context(enforce_context, request.clone())
                    .unwrap();
                assert_eq!(
                    pg_enforce_in("multi", args, &request),
                    want,
                    "{args}: {request:?}"
                );
            }
        }
    }

    /// casbin-go takes the effect of a rule from the eft field of the context's policy definition;
    /// casbin-rs only reads a field named eft of policy definition p.
    #[pg_test]
    fn eft_of_the_context_policy_definition_decides() {
        let conf = MULTIPLE.replace("p2 = sub, obj", "p2 = sub, obj, eft");
        setup("multi_eft", &conf, "p2, bob, /x, deny\np2, bob, /*, allow");
        let pg = |obj: &str| pg_enforce_in("multi_eft", ", '2'", &["bob", obj]);
        assert!(!pg("/x"));
        assert!(pg("/y"));
    }

    #[pg_test]
    fn enforce_context_errors() {
        setup("ctx_err", MULTIPLE, "");
        let err = |args: &str| {
            let sql = format!("select pgcasbin.enforce(array['a', 'b'], 'ctx_err'{args})");
            PgTryBuilder::new(|| {
                Spi::get_one::<bool>(&sql).unwrap();
                String::new()
            })
            .catch_others(|e| match e {
                pg_sys::panic::CaughtError::PostgresError(e) => e.message().to_owned(),
                _ => "other".into(),
            })
            .execute()
        };
        assert_eq!(err(", '3'"), "model \"ctx_err\" has no definition \"r3\"");
        assert_eq!(
            err(", r => 'p2'"),
            "model \"ctx_err\" has no definition \"p2\""
        );
        assert_eq!(
            err(", r => 'r2'"),
            "matcher of model \"ctx_err\" reads r.sub, which enforce context (r2, p, e, m) does not bind"
        );
        assert_eq!(err(""), "model \"ctx_err\" expects 3 request fields, got 2");
        assert_eq!(
            Spi::get_one::<bool>(
                "select pgcasbin.enforce(array['a', 'b'], 'ctx_err', null), \
                 pgcasbin.enforce(array['a', 'b'], 'ctx_err', m => null)"
            ),
            Ok(Some(false))
        );
        assert!(
            Spi::get_one::<bool>("select pgcasbin.enforce(array['root', 'b'], 'ctx_err', '2')")
                .is_ok()
        );
    }
}
