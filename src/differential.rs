//! Differential tests: rbac.enforce / rbac.enforce_set against casbin-rs on the same model and policy.

use pgrx::prelude::*;

#[pg_schema]
mod tests {
    use casbin::{CoreApi, DefaultModel, Enforcer, StringAdapter};
    use pgrx::prelude::*;
    use std::collections::BTreeSet;

    const ACL: &str = "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
";

    const RBAC: &str = "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[role_definition]
g = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
";

    const RBAC_DOM: &str = "
[request_definition]
r = sub, dom, obj, act
[policy_definition]
p = sub, dom, obj, act, eft
[role_definition]
g = _, _, _
g2 = _, _
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && g2(r.obj, p.obj) && r.act == p.act
";

    fn casbin(conf: &str, policy: &str) -> Enforcer {
        pollster::block_on(async {
            let m = DefaultModel::from_str(conf).await.unwrap();
            Enforcer::new(m, StringAdapter::new(policy)).await.unwrap()
        })
    }

    fn lit(v: Option<&str>) -> String {
        v.map_or("null".into(), |v| format!("'{v}'"))
    }

    fn array(vals: &[Option<&str>]) -> String {
        let items: Vec<String> = vals.iter().map(|v| lit(*v)).collect();
        format!("array[{}]::text[]", items.join(", "))
    }

    fn pg_enforce(model: &str, req: &[&str]) -> bool {
        let req: Vec<Option<&str>> = req.iter().map(|v| Some(*v)).collect();
        Spi::get_one(&format!("select rbac.enforce({}, '{model}')", array(&req)))
            .unwrap()
            .unwrap()
    }

    fn pg_set(model: &str, req: &[Option<&str>]) -> BTreeSet<String> {
        Spi::connect(|c| {
            c.select(&format!("select v from rbac.enforce_set({}, '{model}') v", array(req)), None, &[])
                .unwrap()
                .map(|r| r.get::<String>(1).unwrap().unwrap())
                .collect()
        })
    }

    fn cartesian<'a>(domains: &[&[&'a str]]) -> Vec<Vec<&'a str>> {
        domains.iter().fold(vec![vec![]], |acc, d| {
            acc.iter()
                .flat_map(|prefix| {
                    d.iter().map(move |v| {
                        let mut p = prefix.clone();
                        p.push(*v);
                        p
                    })
                })
                .collect()
        })
    }

    fn setup(name: &str, conf: &str, policy: &str) {
        Spi::run(&format!("select rbac.create_model($c${conf}$c$, '{name}')")).unwrap();
        Spi::run(&format!("select * from rbac.load_policy($p${policy}$p$, '{name}')")).unwrap();
    }

    /// Checks enforce on every request in the cartesian product of `domains`, and the set
    /// form for every field: it must contain exactly the allowed values of that field's domain,
    /// and anything else it returns must be allowed too.
    fn differential(name: &str, conf: &str, policy: &str, domains: &[&[&str]]) {
        differential_inner(name, conf, policy, domains, true);
    }

    fn differential_inner(name: &str, conf: &str, policy: &str, domains: &[&[&str]], sets: bool) {
        setup(name, conf, policy);
        let e = casbin(conf, policy);
        let allowed = |req: Vec<String>| e.enforce(req).unwrap();
        let owned = |req: &[&str]| -> Vec<String> { req.iter().map(|s| s.to_string()).collect() };
        for req in cartesian(domains) {
            assert_eq!(pg_enforce(name, &req), allowed(owned(&req)), "enforce {req:?}");
        }
        for hole in (0..domains.len()).filter(|_| sets) {
            let mut rest = domains.to_vec();
            rest.remove(hole);
            for others in cartesian(&rest) {
                let with = |v: &str| {
                    let mut r = owned(&others);
                    r.insert(hole, v.to_owned());
                    r
                };
                let mut req: Vec<Option<&str>> = others.iter().map(|v| Some(*v)).collect();
                req.insert(hole, None);
                let got = pg_set(name, &req);
                for v in domains[hole] {
                    assert_eq!(got.contains(*v), allowed(with(v)), "enforce_set {req:?} value {v}");
                }
                for v in &got {
                    assert!(allowed(with(v)), "enforce_set {req:?} returned disallowed {v}");
                }
            }
        }
    }

    #[pg_test]
    fn acl() {
        differential(
            "acl",
            ACL,
            "p, alice, data1, read\np, bob, data2, write",
            &[&["alice", "bob", "cathy"], &["data1", "data2"], &["read", "write"]],
        );
    }

    #[pg_test]
    fn rbac() {
        differential(
            "rbac",
            RBAC,
            "p, reader, data, read
             p, writer, data, write
             p, admin, data, delete
             g, alice, reader
             g, alice, writer
             g, bob, reader
             g, cathy, admin
             g, admin, writer
             g, dave, cathy",
            &[
                &["alice", "bob", "cathy", "dave", "admin", "erin"],
                &["data", "other"],
                &["read", "write", "delete"],
            ],
        );
    }

    #[pg_test]
    fn rbac_with_domains_resource_groups_and_deny() {
        differential(
            "dom",
            RBAC_DOM,
            "p, admin, d1, ds_a, read, allow
             p, admin, d1, root, write, allow
             p, reader, d1, folder, read, allow
             p, alice, d1, secret, read, deny
             p, staff, d2, folder, write, allow
             p, staff, d2, doc1, read, allow
             g, alice, admin, d1
             g, alice, reader, d1
             g, bob, reader, d1
             g, reader, staff, d2
             g, cathy, staff, d2
             g, bob, cathy, d2
             g2, secret, folder
             g2, doc1, folder
             g2, folder, root",
            &[
                &["alice", "bob", "cathy", "admin", "reader"],
                &["d1", "d2"],
                &["ds_a", "folder", "secret", "doc1", "root"],
                &["read", "write"],
            ],
        );
    }

    /// Follows casbin-go: at most max_hierarchy_level links. casbin-rs stops one link earlier
    /// on chains, so the differential part only covers shorter paths.
    #[pg_test]
    fn role_chain_respects_max_hierarchy_level() {
        let chain: Vec<String> = (0..14).map(|i| format!("g, u{i}, u{}", i + 1)).collect();
        let policy = format!("p, u14, data, read\n{}", chain.join("\n"));
        let subs: Vec<String> = (5..=14).map(|i| format!("u{i}")).collect();
        let subs: Vec<&str> = subs.iter().map(String::as_str).collect();
        differential_inner("chain", RBAC, &policy, &[&subs, &["data"], &["read"]], false);
        assert!(pg_enforce("chain", &["u4", "data", "read"]));
        assert!(!pg_enforce("chain", &["u3", "data", "read"]));
        let want: BTreeSet<String> = (4..=14).map(|i| format!("u{i}")).collect();
        assert_eq!(pg_set("chain", &[None, Some("data"), Some("read")]), want);
    }

    #[pg_test]
    fn rules_written_by_adapters_update_the_closure() {
        setup("adapter", RBAC, "p, reader, data, read");
        assert!(!pg_enforce("adapter", &["erin", "data", "read"]));
        Spi::run("insert into rbac.rule_adapter (ptype, v0, v1) values ('g', 'erin', 'reader')").unwrap();
        assert!(pg_enforce("adapter", &["erin", "data", "read"]));
        Spi::run("delete from rbac.rule_adapter where ptype = 'g'").unwrap();
        assert!(!pg_enforce("adapter", &["erin", "data", "read"]));
    }

    #[pg_test]
    fn callers_need_no_table_privileges() {
        setup("priv", RBAC, "p, reader, data, read\ng, alice, reader");
        Spi::run("create role rbac_tester").unwrap();
        Spi::run("set local role rbac_tester").unwrap();
        assert!(pg_enforce("priv", &["alice", "data", "read"]));
        assert!(Spi::get_one::<bool>("select has_table_privilege('rbac.rule', 'select')").unwrap() == Some(false));
        Spi::run("reset role").unwrap();
    }

    #[pg_test]
    fn principals_and_export() {
        setup("pr", RBAC, "p, reader, data, read\ng, alice, reader\ng, reader, staff");
        let p: Vec<String> = Spi::get_one("select rbac.principals('alice', model => 'pr')").unwrap().unwrap();
        assert_eq!(p, ["alice", "reader", "staff"]);
        let csv: String = Spi::get_one("select rbac.export_policy('pr')").unwrap().unwrap();
        assert_eq!(csv, "p, reader, data, read\ng, alice, reader\ng, reader, staff\n");
    }

    #[pg_test]
    fn load_policy_replace_and_dry_run() {
        setup("lp", RBAC, "p, reader, data, read\ng, alice, reader");
        let counts = |sql: &str| -> Vec<(String, i64, i64, i64)> {
            Spi::connect(|c| {
                c.select(sql, None, &[])
                    .unwrap()
                    .map(|r| {
                        (
                            r.get::<String>(1).unwrap().unwrap(),
                            r.get::<i64>(2).unwrap().unwrap(),
                            r.get::<i64>(3).unwrap().unwrap(),
                            r.get::<i64>(4).unwrap().unwrap(),
                        )
                    })
                    .collect()
            })
        };
        let q = "select * from rbac.load_policy('p, reader, data, read\ng, bob, reader', 'lp', 'replace', true)";
        assert_eq!(counts(q), [("p".into(), 0, 0, 1), ("g".into(), 1, 1, 0)]);
        assert!(pg_enforce("lp", &["alice", "data", "read"]));
        Spi::run(&q.replace("true)", "false)")).unwrap();
        assert!(!pg_enforce("lp", &["alice", "data", "read"]));
        assert!(pg_enforce("lp", &["bob", "data", "read"]));
    }

    #[pg_test]
    fn alter_model_keeps_rules() {
        setup("alt", RBAC, "p, reader, data, read\ng, alice, reader");
        Spi::run(&format!("select rbac.alter_model($c${}$c$, 'alt')", RBAC.replace("r.act == p.act", "r.act == p.act && r.obj == \"data\""))).unwrap();
        assert!(pg_enforce("alt", &["alice", "data", "read"]));
        let n: i64 = Spi::get_one("select count(*) from rbac.rule where model = 'alt'").unwrap().unwrap();
        assert_eq!(n, 2);
    }

    #[pg_test]
    fn runs_in_parallel_workers() {
        setup("par", RBAC, "p, reader, data, read\ng, alice, reader");
        Spi::run("create table par_docs as select g as id from generate_series(1, 1000) g").unwrap();
        Spi::run("set local debug_parallel_query = on").unwrap();
        let n: i64 = Spi::get_one(
            "select count(*) from par_docs where rbac.enforce(array['alice', 'data', 'read'], 'par')",
        )
        .unwrap()
        .unwrap();
        assert_eq!(n, 1000);
    }

    #[pg_test]
    fn null_request_field_is_denied() {
        setup("nul", ACL, "p, alice, data1, read");
        let v: Option<bool> = Spi::get_one("select rbac.enforce(array['alice', null, 'read'], 'nul')").unwrap();
        assert_eq!(v, Some(false));
    }

    #[pg_test]
    #[should_panic(expected = "keyMatch() is not supported")]
    fn unsupported_matcher_is_rejected() {
        Spi::run(&format!("select rbac.create_model($c${}$c$, 'bad')", ACL.replace("r.obj == p.obj", "keyMatch(r.obj, p.obj)")))
            .unwrap();
    }

    #[pg_test]
    fn default_model() {
        Spi::run(&format!("select rbac.create_model($c${ACL}$c$)")).unwrap();
        Spi::run("select rbac.load_policy('p, alice, data1, read')").unwrap();
        assert_eq!(Spi::get_one::<bool>("select rbac.enforce(array['alice', 'data1', 'read'])").unwrap(), Some(true));
        Spi::run("select rbac.drop_model('default')").unwrap();
        assert_eq!(Spi::get_one::<i64>("select count(*) from pg_class where relname like 'rule_default%'").unwrap(), Some(0));
    }
}
