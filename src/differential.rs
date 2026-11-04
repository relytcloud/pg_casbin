//! Differential tests: pgcasbin.enforce against casbin-rs and casbin-go on the same model and policy,
//! plus the rule management API.

use pgrx::prelude::*;

#[pg_schema]
mod tests {
    use casbin::function_map::key_match;
    use casbin::{CoreApi, DefaultModel, EnforceContext, Enforcer, StringAdapter};
    use pgrx::prelude::*;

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
                e.get_role_manager()
                    .write()
                    .matching_fn(None, Some(key_match));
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

    /// pgcasbin.enforce both inlined by the planner hook (constant model) and run as the C function
    /// (non-constant model); the two must agree.
    fn pg_enforce(model: &str, req: &[&str]) -> bool {
        pg_enforce_in(model, "", req)
    }

    /// `pg_enforce` in enforce context `ctx`, given as SQL arguments: `, '2'` or `, r => 'r2'`.
    fn pg_enforce_in(model: &str, ctx: &str, req: &[&str]) -> bool {
        let req: Vec<Option<&str>> = req.iter().map(|v| Some(*v)).collect();
        let (inlined, called) = Spi::get_two::<bool, bool>(&format!(
            "select pgcasbin.enforce({a}, '{model}'{ctx}), pgcasbin.enforce({a}, '{model}' || ''{ctx})",
            a = array(&req)
        ))
        .unwrap();
        assert_eq!(
            inlined, called,
            "inlined and called enforce disagree on {req:?}"
        );
        inlined.unwrap()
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
            "select pgcasbin.create_model($c${conf}$c$, '{name}', role_domain_wildcard => {})",
            lit(wildcard)
        ))
        .unwrap();
        load(name, policy);
    }

    /// Splits a policy line the way Casbin's CSV loader does.
    fn parse_csv_line(line: &str) -> Option<Vec<String>> {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        let finish = |f: &str| {
            let f = f.trim();
            if f.len() >= 2 && f.starts_with('"') && f.ends_with('"') {
                f[1..f.len() - 1].to_owned()
            } else {
                f.to_owned()
            }
        };
        let (mut fields, mut cur, mut quoted) = (vec![], String::new(), false);
        for ch in line.chars() {
            match ch {
                ',' if !quoted => fields.push(finish(&std::mem::take(&mut cur))),
                '"' => {
                    quoted = !quoted;
                    cur.push(ch);
                }
                _ => cur.push(ch),
            }
        }
        fields.push(finish(&cur));
        Some(fields)
    }

    /// Adds a Casbin policy file through pgcasbin.add_policies / pgcasbin.add_roles, one call per
    /// rule type, keeping file order (it decides priority ties).
    fn load(name: &str, policy: &str) {
        let mut groups: Vec<(String, Vec<Vec<String>>)> = vec![];
        for fields in policy.lines().filter_map(parse_csv_line) {
            let (ptype, rule) = fields.split_first().unwrap();
            match groups.iter_mut().find(|g| g.0 == *ptype) {
                Some(g) => g.1.push(rule.to_vec()),
                None => groups.push((ptype.clone(), vec![rule.to_vec()])),
            }
        }
        for (ptype, rules) in groups {
            let width = rules.iter().map(Vec::len).max().unwrap();
            let rows: Vec<String> = rules
                .into_iter()
                .map(|mut r| {
                    r.resize(width, String::new());
                    let vals: Vec<String> = r
                        .iter()
                        .map(|v| format!("'{}'", v.replace('\'', "''")))
                        .collect();
                    format!("array[{}]", vals.join(", "))
                })
                .collect();
            let f = if ptype.starts_with('g') {
                "add_roles"
            } else {
                "add_policies"
            };
            let sql = format!(
                "select pgcasbin.{f}(array[{}]::text[], '{ptype}', '{name}')",
                rows.join(", ")
            );
            assert_eq!(
                Spi::get_one::<bool>(&sql).unwrap(),
                Some(true),
                "{ptype} rules of {name} were not added"
            );
        }
    }

    /// Checks `enforce` against casbin-rs on every request in the cartesian product of `domains`.
    fn differential(name: &str, conf: &str, policy: &str, domains: &[&[&str]]) {
        differential_with(name, conf, policy, domains, None);
    }

    fn differential_with(
        name: &str,
        conf: &str,
        policy: &str,
        domains: &[&[&str]],
        wildcard: Option<&str>,
    ) {
        setup_with(name, conf, policy, wildcard);
        let e = casbin(conf, policy, wildcard.is_some());
        let allowed = |req: Vec<String>| e.enforce(req).unwrap();
        let owned = |req: &[&str]| -> Vec<String> { req.iter().map(ToString::to_string).collect() };
        for req in cartesian(domains) {
            assert_eq!(
                pg_enforce(name, &req),
                allowed(owned(&req)),
                "enforce {req:?}"
            );
        }
    }

    #[pg_test]
    fn acl() {
        differential(
            "acl",
            ACL,
            "p, alice, data1, read\np, bob, data2, write",
            &[
                &["alice", "bob", "cathy"],
                &["data1", "data2"],
                &["read", "write"],
            ],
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

    /// Compares pgcasbin.enforce with casbin-go's answers in tests/casbin-go/cases/*/expected.csv
    /// (regenerate them with `go run . cases/*` in tests/casbin-go).
    #[pg_test]
    fn casbin_go_reference() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/casbin-go/cases");
        let mut dirs: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        dirs.sort();
        let mut failures = vec![];
        for dir in dirs {
            let case = dir.file_name().unwrap().to_str().unwrap().to_owned();
            let name = format!("go_{case}");
            let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap();
            let wildcard = dir.join("wildcard").exists().then_some("*");
            setup_with(&name, &read("model.conf"), &read("policy.csv"), wildcard);
            let ctx = std::fs::read_to_string(dir.join("context")).map_or(String::new(), |c| {
                let names: Vec<&str> = c.trim().split(", ").collect();
                format!(
                    ", r => '{}', p => '{}', e => '{}', m => '{}'",
                    names[0], names[1], names[2], names[3]
                )
            });
            for line in read("expected.csv").lines() {
                let mut req: Vec<&str> = line.split(", ").collect();
                let want = req.pop() == Some("true");
                if pg_enforce_in(&name, &ctx, &req) != want {
                    failures.push(format!("{case}: {line}"));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "casbin-go disagrees on:\n{}",
            failures.join("\n")
        );
    }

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
        for (args, [r, p, ef, m]) in [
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
            for req in cartesian(domains) {
                let ctx = EnforceContext {
                    r_type: r.into(),
                    p_type: p.into(),
                    e_type: ef.into(),
                    m_type: m.into(),
                };
                let want = e
                    .enforce_with_context(
                        ctx,
                        req.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    )
                    .unwrap();
                assert_eq!(pg_enforce_in("multi", args, &req), want, "{args}: {req:?}");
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
            &[
                &["alice", "bob", "carol", "staff"],
                &["data1", "data2"],
                &["read", "write"],
            ],
        );
    }

    /// With no p rules casbin-rs evaluates the matcher once against an all-empty rule.
    #[pg_test]
    fn matcher_without_policy_rules() {
        let conf = ACL.replace(
            "&& r.act == p.act",
            "&& r.act == p.act || r.sub == \"root\"",
        );
        differential(
            "nopol",
            &conf,
            "",
            &[&["root", "alice", ""], &["data1", ""], &["read", ""]],
        );
        Spi::run("select pgcasbin.add_policy(array['alice', 'data1', 'read'], model => 'nopol')")
            .unwrap();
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
        differential_with("chain", RBAC, &policy, &[&subs, &["data"], &["read"]], None);
        assert!(pg_enforce("chain", &["u4", "data", "read"]));
        assert!(!pg_enforce("chain", &["u3", "data", "read"]));
    }

    #[pg_test]
    fn rules_written_by_adapters_update_the_closure() {
        setup("adapter", RBAC, "p, reader, data, read");
        assert!(!pg_enforce("adapter", &["erin", "data", "read"]));
        Spi::run(
            "insert into pgcasbin.rule_adapter (ptype, v0, v1) values ('g', 'erin', 'reader')",
        )
        .unwrap();
        assert!(pg_enforce("adapter", &["erin", "data", "read"]));
        Spi::run("delete from pgcasbin.rule_adapter where ptype = 'g'").unwrap();
        assert!(!pg_enforce("adapter", &["erin", "data", "read"]));
    }

    fn closure_rows(model: &str) -> Vec<String> {
        texts(&format!(
            "select concat_ws(' ', gtype, dom, member, role, depth) from pgcasbin.role_closure \
             where model = '{model}' order by 1"
        ))
    }

    /// The closures the change triggers maintain must equal a full rebuild.
    fn assert_closure_matches_rebuild(model: &str, step: &str) {
        let maintained = closure_rows(model);
        Spi::connect_mut(|client| {
            let m = crate::model::Model::new_from_cached(model)
                .unwrap()
                .unwrap();
            for (g, _) in m.role_types() {
                for sql in m.closure_rebuild_sql_iter(&g) {
                    client.update(sql.as_str(), None, &[]).unwrap();
                }
            }
        });
        assert_eq!(maintained, closure_rows(model), "{model} after {step}");
    }

    /// Random batches of role-link changes, through pgcasbin.rule, the model's table and the
    /// role-definition leaves, with cycles, self links, a wildcard domain and a depth limit.
    #[pg_test]
    fn closure_is_maintained_incrementally() {
        for (model, level, wildcard) in [("ivm", 3, "'*'"), ("ivm_plain", 10, "null")] {
            Spi::run(&format!(
                "select pgcasbin.create_model($c${RBAC_DOM}$c$, '{model}', {level}, {wildcard})"
            ))
            .unwrap();
            let mut seed: u64 = 7;
            let mut next = |n: usize| {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (seed >> 33) as usize % n
            };
            for step in 0..80 {
                let (gtype, dom) = if next(3) == 0 {
                    ("g2", String::new())
                } else {
                    ("g", ["d1", "d2", "*"][next(3)].to_owned())
                };
                let node = |i: usize| format!("a{i}");
                let leaf = format!("pgcasbin.rule_{model}__{gtype}");
                let sql = match next(9) {
                    0..=2 => {
                        let count = 1 + next(4);
                        let rows: Vec<String> = std::iter::repeat_with(|| {
                            format!(
                                "('{gtype}', '{}', '{}', '{dom}')",
                                node(next(7)),
                                node(next(7))
                            )
                        })
                        .take(count)
                        .collect();
                        let rows = rows.join(", ");
                        match next(3) {
                            0 => format!(
                                "insert into pgcasbin.rule (model, ptype, v0, v1, v2) \
                                 select '{model}', * from (values {rows}) v on conflict do nothing"
                            ),
                            1 => format!(
                                "insert into pgcasbin.rule_{model} (ptype, v0, v1, v2) values {rows} on conflict do nothing"
                            ),
                            _ => format!(
                                "insert into {leaf} (ptype, v0, v1, v2) values {rows} on conflict do nothing"
                            ),
                        }
                    }
                    3..=5 => {
                        let table = [
                            String::from("pgcasbin.rule"),
                            format!("pgcasbin.rule_{model}"),
                            leaf.clone(),
                        ][next(3)]
                        .clone();
                        format!(
                            "delete from {table} where model = '{model}' and ptype = '{gtype}' and v0 = '{}'",
                            node(next(7))
                        )
                    }
                    6 | 7 => format!(
                        "update {leaf} r set v1 = '{to}' \
                         where ctid = (select ctid from {leaf} where v0 = '{from}' limit 1) \
                         and not exists (select 1 from {leaf} o where o.v0 = r.v0 and o.v1 = '{to}' and o.v2 = r.v2)",
                        from = node(next(7)),
                        to = node(next(7)),
                    ),
                    _ => format!("truncate {leaf}"),
                };
                Spi::run(&sql).unwrap();
                assert_closure_matches_rebuild(model, &format!("step {step}: {sql}"));
            }
            assert!(
                !closure_rows(model).is_empty(),
                "{model}: the random graph should not end empty"
            );
        }
    }

    /// A drive tree under random moves, inheritance stops and restores, and new files, through the
    /// management API; most of the tree lies outside each change, so the closure update reuses it.
    #[pg_test]
    fn closure_of_a_tree_is_maintained_incrementally() {
        Spi::run(&format!(
            "select pgcasbin.create_model($c${RBAC_DOM}$c$, 'tree', 64);
             select pgcasbin.add_roles(array(
               select array['n' || k, 'n' || (k - 1) / 3] from generate_series(1, 299) k
             ), 'g2', 'tree')"
        ))
        .unwrap();
        assert_closure_matches_rebuild("tree", "load");
        let mut seed: u64 = 11;
        let mut next = |n: u64| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) % n
        };
        for step in 0..60 {
            let (node, to) = (1 + next(299), next(300));
            let sql = match next(4) {
                0 => format!(
                    "select pgcasbin.update_role(r, array['n{node}', 'n{to}'], 'g2', 'tree')
                     from (select array[v0, v1] r from pgcasbin.rule_tree__g2 where v0 = 'n{node}') old"
                ),
                1 => format!("select pgcasbin.remove_filtered_role(0, array['n{node}'], 'g2', 'tree')"),
                2 => format!(
                    "select pgcasbin.add_role(array['n{node}', 'n{to}'], 'g2', 'tree')
                     where not exists (select 1 from pgcasbin.rule_tree__g2 where v0 = 'n{node}')"
                ),
                _ => format!("select pgcasbin.add_role(array['f{step}', 'n{to}'], 'g2', 'tree')"),
            };
            Spi::run(&sql).unwrap();
            assert_closure_matches_rebuild("tree", &format!("step {step}: {sql}"));
        }
    }

    /// A model left by an older pg_casbin errors until refresh_model recompiles it; the refresh
    /// keeps its rules, indexes and closure.
    #[pg_test]
    fn refresh_model_recompiles_an_outdated_model() {
        setup(
            "refresh",
            RBAC,
            "p, reader, data, read\ng, alice, reader\ng, bob, alice",
        );
        let indexes = || {
            texts(
                "select indexdef from pg_indexes where schemaname = 'pgcasbin' \
                 and (tablename like 'rule\\_refresh%' or tablename like 'role\\_closure\\_refresh%') \
                 order by 1",
            )
        };
        let before = (indexes(), closure_rows("refresh"));
        Spi::run(
            "update pgcasbin.model set compiler_version = 0, compiled = '{}' where name = 'refresh';
             delete from pgcasbin.role_closure where model = 'refresh'",
        )
        .unwrap();
        unsafe {
            pg_sys::CacheInvalidateRelcacheByRelid(crate::model::model_relid_and_owner().0);
            pg_sys::CommandCounterIncrement();
        }
        assert!(matches!(
            crate::model::Model::new_from_cached("refresh"),
            Err(crate::Error::OutdatedModel(_))
        ));
        Spi::run("select pgcasbin.refresh_model('refresh')").unwrap();
        assert!(pg_enforce("refresh", &["bob", "data", "read"]));
        assert_eq!((indexes(), closure_rows("refresh")), before);
    }

    /// Fields a rule type does not define must stay empty, also when written directly.
    #[pg_test]
    #[should_panic(expected = "unused_fields_empty")]
    fn unused_rule_fields_must_stay_empty() {
        setup("unused", RBAC, "g, alice, reader");
        Spi::run("insert into pgcasbin.rule_unused__g (ptype, v0, v1, v2) values ('g', 'bob', 'reader', 'x')").unwrap();
    }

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

    fn bools(sql: &str) -> bool {
        Spi::get_one::<bool>(sql).unwrap().unwrap()
    }

    fn texts(sql: &str) -> Vec<String> {
        Spi::connect(|c| {
            c.select(sql, None, &[])
                .unwrap()
                .map(|r| r.get::<String>(1).unwrap().unwrap())
                .collect()
        })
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
    #[should_panic(expected = "rule has no field \"suub\"")]
    fn get_policy_rejects_unknown_fields() {
        setup("gpx", RBAC, "p, reader, data, read");
        texts("select p::text from pgcasbin.get_policy('p', 'gpx') p where p->>'suub' = 'x'");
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

    const TENANT: &str = "
[request_definition]
r = sub, tenant, obj, act
[policy_definition]
p = sub, tenant, obj, act, eft, priority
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
             g, user_a, tenant_admin, t1
             g, user_b, tenant_member, t1
             g, user_b, ag::pkg_manage, t1
             g, ag::pkg_manage, ag::pkg_write, *
             g, ag::pkg_write, ag::pkg_read, *
             g, user_c, tenant_admin, t2
             g, user_d, tenant_member, *",
            &[
                &[
                    "user_a",
                    "user_b",
                    "user_c",
                    "user_d",
                    "tenant_admin",
                    "ag::pkg_read",
                ],
                &["t1", "t2"],
                &[
                    "doc:public",
                    "doc:private",
                    "drive:x",
                    "drive:",
                    "drive",
                    "other",
                ],
                &["read", "write"],
            ],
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
            .filter_map(|e| {
                e.ok()?
                    .file_name()
                    .to_str()?
                    .strip_suffix("-casbin_model.conf")
                    .map(str::to_owned)
            })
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
        let rows: Vec<Vec<String>> = dump.lines().skip(1).filter_map(parse_csv_line).collect();
        Spi::run(&format!(
            "select pgcasbin.create_model($c${conf}$c$, '{name}', role_domain_wildcard => '*')"
        ))
        .unwrap();
        let col = |i: usize| -> Vec<String> { rows.iter().map(|r| r[i].clone()).collect() };
        let ids: Vec<i64> = rows.iter().map(|r| r[0].parse().unwrap()).collect();
        Spi::run_with_args(
            "insert into pgcasbin.rule (id, model, ptype, v0, v1, v2, v3, v4, v5) \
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
        ordered.sort_by_key(|r| {
            (
                r[1] != "p",
                r[7].parse::<i64>().unwrap_or(i64::MAX),
                r[0].parse::<i64>().unwrap(),
            )
        });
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
        let allowed = |req: &[&str]| {
            e.enforce(req.iter().map(ToString::to_string).collect::<Vec<_>>())
                .unwrap()
        };

        let of = |pt: &'static str| rows.iter().filter(move |r| r[1] == pt);
        let user_tenants: Vec<(&str, &str)> = of("g")
            .filter(|r| r[2].starts_with("user::") && r[4] != "*")
            .map(|r| (r[2].as_str(), r[4].as_str()))
            .collect();
        let tenants: Vec<&str> = user_tenants.iter().map(|t| t.1).collect();
        let concrete: Vec<String> = of("p").map(|r| r[4].replace('*', "zz-test")).collect();
        let acts: Vec<&str> = of("p")
            .map(|r| r[5].as_str())
            .filter(|a| *a != "*")
            .chain(["nope"])
            .collect();
        let mut rng = Rng(0x9e3779b97f4a7c15);
        let (mut checked, mut granted) = (0, 0);
        for (user, tenant) in user_tenants.iter().step_by(2) {
            for j in 0..15 {
                let tenant = if j % 10 == 9 {
                    rng.pick(&tenants)
                } else {
                    tenant
                };
                let req = [
                    *user,
                    *tenant,
                    rng.pick(&concrete).as_str(),
                    *rng.pick(&acts),
                ];
                let want = allowed(&req);
                assert_eq!(pg_enforce(name, &req), want, "{name}: enforce {req:?}");
                checked += 1;
                granted += want as usize;
            }
        }
        assert!(
            granted > 0 && granted < checked,
            "{name}: {granted}/{checked} granted"
        );
    }
}
