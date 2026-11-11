//! pgcasbin.enforce against casbin-rs on the same models and policies, and against casbin-go's
//! answers in tests/casbin-go/cases.

use pgrx::prelude::*;

#[pg_schema]
mod tests {
    use super::super::*;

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
        Spi::run("insert into pgcasbin.rule_nopol__p values (default, 'alice', 'data1', 'read')")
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

    /// A matcher reading the object inside a disjunction: a grant on the item (keyMatch, with a
    /// pattern), on a folder above it (g2) or on the parent the request names. Each request field
    /// read from a row lists its candidates unless a rule matches an alternative naming none.
    #[pg_test]
    fn object_read_in_disjunction() {
        differential(
            "orobj",
            "
[request_definition]
r = sub, dom, obj, act, parent
[policy_definition]
p = sub, dom, obj, act, eft, priority
[role_definition]
g = _, _, _
g2 = _, _, _
g3 = _, _
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = r.dom == p.dom && g(r.sub, p.sub, r.dom) && g3(r.act, p.act) && (keyMatch(r.obj, p.obj) || g2(r.obj, p.obj, r.dom) || (r.parent != \"\" && g2(r.parent, p.obj, r.dom)))
",
            "p, u2, d, d1, viewer, deny, 5
             p, u1, d, f1, viewer, allow, 10
             p, u2, d, root, viewer, allow, 10
             p, u3, d, f*, viewer, allow, 10
             p, grp, d, sub1, editor, allow, 10
             g, u1, grp, d
             g2, d1, root, d
             g2, sub1, d1, d
             g3, read, viewer
             g3, viewer, editor
             g3, write, editor",
            &[
                &["u1", "u2", "u3", "grp"],
                &["d", "e"],
                &["f1", "f2", "d1", "sub1", "root"],
                &["read", "write"],
                &["", "d1", "sub1", "root"],
            ],
        );
    }

    /// Folders as a tree whose paths are kept (deep), and with leafy, those of roles only: grants on
    /// a folder reach the files and folders below it, in its domain, up to the hierarchy limit.
    #[pg_test]
    fn deep_folder_trees() {
        let conf = RBAC_DOM
            .replace(
                "g = _, _, _\n",
                "g = _, _, _\n#[pg_casbin.constraints] tree\n#[pg_casbin.hints] deep\n",
            )
            .replace(
                "g2 = _, _\n",
                "g2 = _, _\n#[pg_casbin.constraints] tree\n#[pg_casbin.hints] deep\n",
            );
        differential(
            "deeptree",
            &conf,
            "p, alice, d1, root, read, allow
             p, bob, d1, f2, read, allow
             p, carol, d2, sub, read, allow
             p, alice, d1, sub, read, deny
             g, alice, admins, d1
             g, admins, staff, d1
             g, carol, staff, d2
             g2, sub, root
             g2, f1, root
             g2, f2, sub
             g2, f3, f2",
            &[
                &["alice", "bob", "carol", "admins"],
                &["d1", "d2"],
                &["root", "sub", "f1", "f2", "f3", "other"],
                &["read", "write"],
            ],
        );
    }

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

    /// Compares pgcasbin.enforce with casbin-go's answers in tests/casbin-go/cases/*/expected.csv
    /// (regenerate them with `go run . cases/*` in tests/casbin-go).
    #[pg_test]
    fn casbin_go_reference() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/casbin-go/cases");
        let failures = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().path())
            .sorted()
            .flat_map(|dir| {
                let case = dir.file_name().unwrap().to_str().unwrap().to_owned();
                let name = format!("go_{case}");
                let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap();
                let wildcard = dir.join("wildcard").exists().then_some("*");
                setup_with(&name, &read("model.conf"), &read("policy.csv"), wildcard);
                let enforce_context =
                    std::fs::read_to_string(dir.join("context")).map_or(String::new(), |c| {
                        let (r, p, e, m) = c.trim().split(", ").collect_tuple().unwrap();
                        format!(", r => '{r}', p => '{p}', e => '{e}', m => '{m}'")
                    });
                read("expected.csv")
                    .lines()
                    .filter(|line| {
                        let mut request: Vec<&str> = line.split(", ").collect();
                        let want = request.pop() == Some("true");
                        pg_enforce_in(&name, &enforce_context, &request) != want
                    })
                    .map(|line| format!("{case}: {line}"))
                    .collect_vec()
            })
            .collect_vec();
        assert!(
            failures.is_empty(),
            "casbin-go disagrees on:\n{failures}",
            failures = failures.join("\n")
        );
    }
}
