//! Differential tests: rbac.enforce / rbac.enforce_set against casbin-rs on the same model and policy.

use pgrx::prelude::*;

#[pg_schema]
mod tests {
    use casbin::function_map::key_match;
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

    const OPERATORS: &str = "
[request_definition]
r = sub, obj, act, ip
[policy_definition]
p = sub, obj, act, ip
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = (r.sub == p.sub || r.sub in [\"root\", \"admin\"]) && keyMatch2(r.obj, p.obj) && regexMatch(r.act, p.act) && ipMatch(r.ip, p.ip) && r.sub != \"banned\" && !(r.act == \"purge\")
";

    const PATTERNS: &str = "
[request_definition]
r = sub, obj
[policy_definition]
p = sub, obj
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && (keyMatch3(r.obj, p.obj) || keyMatch4(r.obj, p.obj) || keyMatch5(r.obj, p.obj) || globMatch(r.obj, p.obj))
";

    /// With `wildcard`, role links in domain '*' apply in every domain (keyMatch domain matching).
    fn casbin(conf: &str, policy: &str, wildcard: bool) -> Enforcer {
        pollster::block_on(async {
            let m = DefaultModel::from_str(conf).await.unwrap();
            let mut e = Enforcer::new(m, StringAdapter::new(policy)).await.unwrap();
            if wildcard {
                e.get_role_manager().write().matching_fn(None, Some(key_match));
                e.build_role_links().unwrap();
            }
            e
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
        setup_with(name, conf, policy, None);
    }

    fn setup_with(name: &str, conf: &str, policy: &str, wildcard: Option<&str>) {
        Spi::run(&format!(
            "select rbac.create_model($c${conf}$c$, '{name}', role_domain_wildcard => {})",
            lit(wildcard)
        ))
        .unwrap();
        Spi::run(&format!("select * from rbac.load_policy($p${policy}$p$, '{name}')")).unwrap();
    }

    /// Indexes of request fields the model can enumerate with enforce_set.
    fn invertible(name: &str) -> Vec<usize> {
        Spi::connect(|c| {
            c.select(
                "select (array_position(array(select jsonb_array_elements_text(compiled->'request')), f) - 1)::int8 \
                 from rbac.model, jsonb_array_elements_text(compiled->'invertible') f where name = $1",
                None,
                &[name.into()],
            )
            .unwrap()
            .map(|r| r.get::<i64>(1).unwrap().unwrap() as usize)
            .collect()
        })
    }

    /// Checks `enforce` on every request in the cartesian product of `domains`, and the set
    /// form for every field the model can enumerate: it must contain exactly the allowed values
    /// of that field's domain, and anything else it returns must be allowed too.
    fn differential(name: &str, conf: &str, policy: &str, domains: &[&[&str]]) {
        differential_with(name, conf, policy, domains, true, None);
    }

    fn differential_with(
        name: &str,
        conf: &str,
        policy: &str,
        domains: &[&[&str]],
        sets: bool,
        wildcard: Option<&str>,
    ) {
        setup_with(name, conf, policy, wildcard);
        let e = casbin(conf, policy, wildcard.is_some());
        let allowed = |req: Vec<String>| e.enforce(req).unwrap();
        let owned = |req: &[&str]| -> Vec<String> { req.iter().map(|s| s.to_string()).collect() };
        for req in cartesian(domains) {
            assert_eq!(pg_enforce(name, &req), allowed(owned(&req)), "enforce {req:?}");
        }
        for hole in invertible(name).into_iter().filter(|_| sets) {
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
    fn operators_and_casbin_functions() {
        differential(
            "ops",
            OPERATORS,
            "p, alice, /books/:id, ^(read|list)$, 192.168.0.0/16
             p, bob, /files/*, write, 10.0.0.1
             p, banned, /books/:id, read, 192.168.0.0/16
             p, alice, /admin/:x, purge|read, 10.0.0.0/8",
            &[
                &["alice", "bob", "root", "banned", "eve"],
                &["/books/1", "/books/1/x", "/files/a/b", "/admin/x", "/x"],
                &["read", "list", "write", "purge", "reading"],
                &["192.168.1.5", "10.0.0.1", "10.0.0.2"],
            ],
        );
    }

    /// Compares rbac.enforce with casbin-go's answers in tests/casbin-go/cases/*/expected.csv
    /// (regenerate them with `go run . cases/*` in tests/casbin-go).
    #[pg_test]
    fn casbin_go_reference() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/casbin-go/cases");
        let mut dirs: Vec<_> = std::fs::read_dir(&root).unwrap().map(|e| e.unwrap().path()).collect();
        dirs.sort();
        let mut failures = vec![];
        for dir in dirs {
            let case = dir.file_name().unwrap().to_str().unwrap().to_owned();
            let name = format!("go_{case}");
            let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap();
            let wildcard = dir.join("wildcard").exists().then_some("*");
            setup_with(&name, &read("model.conf"), &read("policy.csv"), wildcard);
            for line in read("expected.csv").lines() {
                let mut req: Vec<&str> = line.split(", ").collect();
                let want = req.pop() == Some("true");
                if pg_enforce(&name, &req) != want {
                    failures.push(format!("{case}: {line}"));
                }
            }
        }
        assert!(failures.is_empty(), "casbin-go disagrees on:\n{}", failures.join("\n"));
    }

    #[pg_test]
    fn deny_override_effect() {
        differential(
            "denyov",
            "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act, eft
[role_definition]
g = _, _
[policy_effect]
e = !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
",
            "p, alice, data1, write, deny
             p, staff, data2, read, deny
             p, bob, data1, read, allow
             g, carol, staff",
            &[&["alice", "bob", "carol", "staff"], &["data1", "data2"], &["read", "write"]],
        );
    }

    /// With no p rules casbin-rs evaluates the matcher once against an all-empty rule.
    #[pg_test]
    fn matcher_without_policy_rules() {
        let conf = ACL.replace("&& r.act == p.act", "&& r.act == p.act || r.sub == \"root\"");
        differential("nopol", &conf, "", &[&["root", "alice", ""], &["data1", ""], &["read", ""]]);
        Spi::run("select rbac.load_policy('p, alice, data1, read', 'nopol')").unwrap();
        assert!(pg_enforce("nopol", &["alice", "data1", "read"]));
        assert!(!pg_enforce("nopol", &["", "", ""]));
    }

    #[pg_test]
    fn path_and_glob_patterns() {
        differential(
            "pat",
            PATTERNS,
            "p, alice, /books/{id}
             p, bob, /parent/{id}/child/{id}
             p, carol, /api/*/info
             p, dave, /data/**
             p, erin, /static/*.css",
            &[
                &["alice", "bob", "carol", "dave", "erin"],
                &[
                    "/books/7",
                    "/books/7/x",
                    "/books/7?x=1",
                    "/parent/1/child/1",
                    "/parent/1/child/2",
                    "/api/v1/info",
                    "/api/v1/v2/info",
                    "/data/a/b",
                    "/static/site.css",
                    "/static/a/b.css",
                ],
            ],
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
        differential_with("chain", RBAC, &policy, &[&subs, &["data"], &["read"]], false, None);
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
    #[should_panic(expected = "myFunc() is not supported")]
    fn unsupported_matcher_is_rejected() {
        Spi::run(&format!("select rbac.create_model($c${}$c$, 'bad')", ACL.replace("r.obj == p.obj", "myFunc(r.obj, p.obj)")))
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

    const TENANT: &str = "
[request_definition]
r = sub, tenant, obj, act
[policy_definition]
p = sub, tenant, obj, act, eft, priority
p2 = sub, tenant, obj
[role_definition]
g = _, _, _
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = (r.tenant == p.tenant || p.tenant == \"*\") && (r.act == p.act || p.act == \"*\") && keyMatch(r.obj, p.obj) && g(r.sub, p.sub, r.tenant)
";

    /// Tenant wildcards, keyMatch prefixes, '*'-domain package roles and a higher-priority deny.
    /// Rules are listed in priority order, which is the order casbin-rs evaluates them in.
    #[pg_test]
    fn tenant_wildcards_key_match_and_priority() {
        differential_with(
            "ent",
            TENANT,
            "p, user_a, t1, doc:*, read, deny, 1
             p, user_c, t2, doc:private, write, allow, 5
             p, tenant_admin, *, doc:*, *, allow, 10
             p, tenant_member, *, doc:public, read, allow, 20
             p, ag::pkg_read, t1, drive:*, read, allow, 20
             p2, user_a, t1, boundary
             g, user_a, tenant_admin, t1
             g, user_b, tenant_member, t1
             g, user_b, ag::pkg_manage, t1
             g, ag::pkg_manage, ag::pkg_write, *
             g, ag::pkg_write, ag::pkg_read, *
             g, user_c, tenant_admin, t2
             g, user_d, tenant_member, *",
            &[
                &["user_a", "user_b", "user_c", "user_d", "tenant_admin", "ag::pkg_read"],
                &["t1", "t2"],
                &["doc:public", "doc:private", "drive:x", "drive:", "drive", "other"],
                &["read", "write"],
            ],
            true,
            Some("*"),
        );
    }

    struct Rng(u64);

    impl Rng {
        fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            &xs[(self.0 % xs.len() as u64) as usize]
        }
    }

    /// Replays real casbin_rule dumps (`<name>-casbin_model.conf` + `<name>-casbin_rule.csv`
    /// in the crate root, not committed) against casbin-rs; skipped when none are present.
    #[pg_test]
    fn production_samples() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().to_str()?.strip_suffix("-casbin_model.conf").map(str::to_owned))
            .filter(|n| dir.join(format!("{n}-casbin_rule.csv")).exists())
            .collect();
        names.sort();
        for (i, n) in names.iter().enumerate() {
            let conf = std::fs::read_to_string(dir.join(format!("{n}-casbin_model.conf"))).unwrap();
            let dump = std::fs::read_to_string(dir.join(format!("{n}-casbin_rule.csv"))).unwrap();
            replay_sample(&format!("sample{i}"), &conf, &dump);
        }
    }

    fn replay_sample(name: &str, conf: &str, dump: &str) {
        let rows: Vec<Vec<String>> =
            dump.lines().skip(1).filter_map(crate::policy::parse_csv_line).collect();
        Spi::run(&format!("select rbac.create_model($c${conf}$c$, '{name}', role_domain_wildcard => '*')")).unwrap();
        let col = |i: usize| -> Vec<String> { rows.iter().map(|r| r[i].clone()).collect() };
        let ids: Vec<i64> = rows.iter().map(|r| r[0].parse().unwrap()).collect();
        Spi::run_with_args(
            "insert into rbac.rule (id, model, ptype, v0, v1, v2, v3, v4, v5) \
             select id, $2, ptype, v0, v1, v2, v3, v4, v5 \
             from unnest($1, $3, $4, $5, $6, $7, $8, $9) u(id, ptype, v0, v1, v2, v3, v4, v5)",
            &[
                ids.into(),
                name.into(),
                col(1).into(),
                col(2).into(),
                col(3).into(),
                col(4).into(),
                col(5).into(),
                col(6).into(),
                col(7).into(),
            ],
        )
        .unwrap();

        // casbin-rs evaluates the priority effect in load order, so load p rules sorted by priority.
        let mut ordered: Vec<&Vec<String>> = rows.iter().collect();
        ordered.sort_by_key(|r| (r[1] != "p", r[7].parse::<i64>().unwrap_or(i64::MAX), r[0].parse::<i64>().unwrap()));
        let policy: Vec<String> = ordered
            .iter()
            .map(|r| {
                let mut f: Vec<&str> = r[1..].iter().map(String::as_str).collect();
                while f.last() == Some(&"") {
                    f.pop();
                }
                f.join(", ")
            })
            .collect();
        let e = casbin(conf, &policy.join("\n"), true);
        let allowed = |req: &[&str]| e.enforce(req.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();

        let of = |pt: &'static str| rows.iter().filter(move |r| r[1] == pt);
        let user_tenants: Vec<(&str, &str)> = of("g")
            .filter(|r| r[2].starts_with("user::") && r[4] != "*")
            .map(|r| (r[2].as_str(), r[4].as_str()))
            .collect();
        let tenants: Vec<&str> = user_tenants.iter().map(|t| t.1).collect();
        let concrete: Vec<String> = of("p").map(|r| r[4].replace('*', "zz-test")).collect();
        let acts: Vec<&str> = of("p").map(|r| r[5].as_str()).filter(|a| *a != "*").chain(["nope"]).collect();
        let mut subjects: Vec<&str> = user_tenants.iter().map(|t| t.0).collect();
        subjects.extend(of("p").map(|r| r[2].as_str()));
        subjects.sort();
        subjects.dedup();

        let mut rng = Rng(0x9e3779b97f4a7c15);
        let (mut checked, mut granted) = (0, 0);
        let mut set_probes = vec![];
        for (k, (user, tenant)) in user_tenants.iter().enumerate().step_by(2) {
            for j in 0..15 {
                let tenant = if j % 10 == 9 { rng.pick(&tenants) } else { tenant };
                let req = [*user, *tenant, rng.pick(&concrete).as_str(), *rng.pick(&acts)];
                let want = allowed(&req);
                assert_eq!(pg_enforce(name, &req), want, "{name}: enforce {req:?}");
                checked += 1;
                granted += want as usize;
                if want && k % 40 == 0 && j == 0 {
                    set_probes.push((req[1], req[2], req[3]));
                }
            }
        }
        assert!(granted > 0 && granted < checked, "{name}: {granted}/{checked} granted");

        for (tenant, obj, act) in set_probes {
            let got = pg_set(name, &[None, Some(tenant), Some(obj), Some(act)]);
            for s in &subjects {
                assert_eq!(got.contains(*s), allowed(&[s, tenant, obj, act]), "{name}: enforce_set {s} {tenant} {obj} {act}");
            }
            for s in &got {
                assert!(allowed(&[s, tenant, obj, act]), "{name}: enforce_set returned disallowed {s}");
            }
        }
    }
}
