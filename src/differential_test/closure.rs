//! Role closures kept by triggers, compared with a full rebuild.

use pgrx::prelude::*;

#[pg_schema]
mod tests {
    use super::super::*;

    #[pg_test]
    fn rule_writes_update_the_closure() {
        setup("writes", RBAC, "p, reader, data, read");
        assert!(!pg_enforce("writes", &["erin", "data", "read"]));
        Spi::run("insert into pgcasbin.rule_writes__g (member, role) values ('erin', 'reader')")
            .unwrap();
        assert!(pg_enforce("writes", &["erin", "data", "read"]));
        Spi::run("delete from pgcasbin.rule_writes__g").unwrap();
        assert!(!pg_enforce("writes", &["erin", "data", "read"]));
    }

    /// Reflexive closure rows follow the values of `p.sub`, which `g(r.sub, p.sub)` joins: added
    /// with the first rule holding a value, dropped with the last, as a rebuild has them.
    #[pg_test]
    fn reflexive_closure_rows_follow_rules() {
        setup("reflexive", RBAC, "p, reader, data, read\ng, alice, reader");
        let reflexive = || {
            texts(
                "select member from pgcasbin._role_closure_reflexive__g \
                 where depth = 0 order by 1",
            )
        };
        assert_eq!(reflexive(), ["", "reader"]);
        Spi::run(
            "insert into pgcasbin.rule_reflexive__p (sub, obj, act) \
             values ('bob', 'data', 'write'), ('bob', 'logs', 'write')",
        )
        .unwrap();
        assert!(pg_enforce("reflexive", &["bob", "data", "write"]));
        Spi::run(
            "update pgcasbin.rule_reflexive__p set sub = 'carol' \
             where (sub, obj, act) = ('bob', 'data', 'write')",
        )
        .unwrap();
        Spi::run(
            "insert into pgcasbin.rule_reflexive__p (sub, obj, act) values ('dave', 'logs', 'read')",
        )
        .unwrap();
        // bob still holds a rule.
        assert_eq!(reflexive(), ["", "bob", "carol", "dave", "reader"]);
        Spi::run(
            "delete from pgcasbin.rule_reflexive__p where (sub, obj, act) = ('bob', 'logs', 'write')",
        )
        .unwrap();
        Spi::run("delete from pgcasbin.rule_reflexive__p where sub = 'dave'").unwrap();
        assert_eq!(reflexive(), ["", "carol", "reader"]);
        assert!(!pg_enforce("reflexive", &["bob", "logs", "write"]));
        assert!(pg_enforce("reflexive", &["carol", "data", "write"]));
        assert!(pg_enforce("reflexive", &["alice", "data", "read"]));
        assert_closure_matches_rebuild("reflexive", "rule changes");
    }

    /// A member reaching a role through a wildcard link reaches that role's new links of a
    /// concrete domain in that domain.
    #[pg_test]
    fn wildcard_links_lead_to_new_links_of_a_domain() {
        for (model, conf) in [
            ("wild", RBAC_DOM.to_owned()),
            ("wild_leafy", leafy_conf(RBAC_DOM)),
        ] {
            setup_with(model, &conf, "g, a1, a3, *", Some("*"));
            Spi::run(&format!(
                "insert into pgcasbin.rule_{model}__g values (default, 'a3', 'a4', 'd2')"
            ))
            .unwrap();
            assert!(pg_enforce_has_link(model, "a1", "a4", "d2"));
            assert!(pg_enforce_has_link(model, "a1", "a3", "d1"));
            assert!(!pg_enforce_has_link(model, "a4", "a1", "d2"));
            assert_closure_matches_rebuild(model, "a link below a wildcard one");
        }
    }

    /// Rows of the closure tables of model `model` inserted, updated and deleted by this
    /// transaction so far, per role definition.
    fn closure_writes(model: &str) -> Vec<String> {
        texts(&format!(
            "select relname || ' ' || pg_stat_get_xact_tuples_inserted(oid) || ' ' \
             || pg_stat_get_xact_tuples_updated(oid) || ' ' || pg_stat_get_xact_tuples_deleted(oid) \
             from pg_class where relname like '\\_role\\_closure\\_{model}\\_\\_%' order by 1"
        ))
    }

    /// Updates that leave the fields of every row as they were do not touch the closures; others
    /// recompute those of the rows whose fields changed.
    #[pg_test]
    fn updates_of_extra_columns_leave_closures_alone() {
        let conf = RBAC_RESOURCES.replace(
            "g = _, _\n",
            "g = _, _\n#[pg_casbin.extra_columns] note text\n",
        );
        setup(
            "notes",
            &conf,
            "p, reader, data, read\ng, alice, reader\ng, bob, reader\ng2, d1, data",
        );
        let before = closure_writes("notes");
        Spi::run(
            "update pgcasbin.rule_notes__g set note = 'reviewed';
             update pgcasbin.rule_notes__g set member = member;
             insert into pgcasbin.rule_notes__g (member, role) values ('alice', 'reader')
               on conflict (member, role) do update set note = 'again'",
        )
        .unwrap();
        assert_eq!(closure_writes("notes"), before);
        Spi::run("update pgcasbin.rule_notes__g set role = 'writer', note = 'moved' where member = 'bob'")
            .unwrap();
        assert_ne!(closure_writes("notes"), before);
        assert!(!pg_enforce("notes", &["bob", "d1", "read"]));
        assert!(pg_enforce("notes", &["alice", "d1", "read"]));
        assert_closure_matches_rebuild("notes", "updates");
    }

    /// TRUNCATE rebuilds the closure of its own role definition only.
    #[pg_test]
    fn truncate_rebuilds_its_role_definition() {
        setup(
            "trunc",
            RBAC_RESOURCES,
            "p, reader, data, read\ng, alice, reader\ng2, d1, data",
        );
        let g_writes = || closure_writes("trunc")[0].clone();
        let before = g_writes();
        Spi::run("truncate pgcasbin.rule_trunc__g2").unwrap();
        assert_eq!(g_writes(), before);
        assert!(!pg_enforce("trunc", &["alice", "d1", "read"]));
        assert!(pg_enforce("trunc", &["alice", "data", "read"]));
        assert_closure_matches_rebuild("trunc", "truncate g2");
        // Truncating rules drops the self rows of their values with them.
        Spi::run("truncate pgcasbin.rule_trunc__p").unwrap();
        assert_closure_matches_rebuild("trunc", "truncate p");
    }

    /// The closures the change triggers maintain must equal a full rebuild.
    fn assert_closure_matches_rebuild(model: &str, step: &str) {
        let maintained = closure_rows(model);
        Spi::connect_mut(|client| {
            let m = crate::model::Model::new_from_cached(model)
                .unwrap()
                .unwrap();
            for (g, _) in m.role_types() {
                for sql in m.closure_rebuild_stmt_iter(g) {
                    client.update(sql.as_str(), None, &[]).unwrap();
                }
            }
        });
        assert_eq!(maintained, closure_rows(model), "{model} after {step}");
    }

    /// Random batches of role-link changes, with cycles, self links, a wildcard domain and a depth
    /// limit.
    #[pg_test]
    fn closure_is_maintained_incrementally() {
        for (model, level, wildcard, leafy) in [
            ("ivm", 3, "'*'", false),
            ("ivm_plain", 10, "null", false),
            ("ivm_leafy", 3, "'*'", true),
            ("ivm_leafy_plain", 10, "null", true),
        ] {
            let conf = if leafy {
                leafy_conf(RBAC_DOM)
            } else {
                RBAC_DOM.to_owned()
            };
            Spi::run(&format!(
                "select pgcasbin.create_model($c${conf}$c$, '{model}', {level}, {wildcard})"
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
                    ("g2", None)
                } else {
                    ("g", Some(["d1", "d2", "*"][next(3)]))
                };
                let (columns, dom_value, same_dom) = match dom {
                    Some(d) => (
                        "member, role, dom",
                        format!(", '{d}'"),
                        " and o.dom = r.dom",
                    ),
                    None => ("member, role", String::new(), ""),
                };
                let node = |i: usize| format!("a{i}");
                let leaf = format!("pgcasbin.rule_{model}__{gtype}");
                let sql = match next(9) {
                    0..=2 => {
                        let count = 1 + next(4);
                        let rows: Vec<String> = std::iter::repeat_with(|| {
                            format!("('{}', '{}'{dom_value})", node(next(7)), node(next(7)))
                        })
                        .take(count)
                        .collect();
                        format!(
                            "insert into {leaf} ({columns}) values {} on conflict do nothing",
                            rows.join(", ")
                        )
                    }
                    3..=5 => format!("delete from {leaf} where member = '{}'", node(next(7))),
                    6 | 7 => format!(
                        "update {leaf} r set role = '{to}' \
                         where ctid = (select ctid from {leaf} where member = '{from}' limit 1) \
                         and not exists (select 1 from {leaf} o where o.member = r.member and o.role = '{to}'{same_dom})",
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

    /// A drive tree under random moves, inheritance stops and restores, and new files; most of the
    /// tree lies outside each change, so the closure update reuses it.
    #[pg_test]
    fn closure_of_a_tree_is_maintained_incrementally() {
        Spi::run(&format!(
            "select pgcasbin.create_model($c${RBAC_DOM}$c$, 'tree', 64);
             insert into pgcasbin.rule_tree__g2 (member, role)
               select 'n' || k, 'n' || (k - 1) / 3 from generate_series(1, 299) k"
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
                    "update pgcasbin.rule_tree__g2 set role = 'n{to}' where member = 'n{node}'
                     and not exists (select 1 from pgcasbin.rule_tree__g2 where (member, role) = ('n{node}', 'n{to}'))"
                ),
                1 => format!("delete from pgcasbin.rule_tree__g2 where member = 'n{node}'"),
                2 => format!(
                    "insert into pgcasbin.rule_tree__g2 (member, role) select 'n{node}', 'n{to}'
                     where not exists (select 1 from pgcasbin.rule_tree__g2 where member = 'n{node}')"
                ),
                _ => format!(
                    "insert into pgcasbin.rule_tree__g2 (member, role) values ('f{step}', 'n{to}')"
                ),
            };
            Spi::run(&sql).unwrap();
            assert_closure_matches_rebuild("tree", &format!("step {step}: {sql}"));
        }
    }

    /// Runs `sql`, returning `ok` or the message of the error it raised, which rolls it back.
    fn try_sql(sql: &str) -> String {
        Spi::run(
            "create or replace function pg_temp.try_sql(q text) returns text language plpgsql as $$
             begin execute q; return 'ok'; exception when others then return sqlerrm; end $$",
        )
        .unwrap();
        texts(&format!("select pg_temp.try_sql($q${sql}$q$)"))[0].clone()
    }

    /// Links of a tree have one role per member in each domain, none in the wildcard domain, and
    /// no cycle, whether a statement writes one link or many.
    #[pg_test]
    fn tree_links_are_checked() {
        for (model, hints) in [("tlinks", ""), ("tlinks_deep", "#[pg_casbin.hints] deep\n")] {
            let conf = RBAC_DOM.replace(
                "g = _, _, _\n",
                &format!("g = _, _, _\n#[pg_casbin.constraints] tree\n{hints}"),
            );
            setup_with(model, &conf, "g, a, b, d1\ng, b, c, d1", Some("*"));
            let insert = |values: &str| {
                try_sql(&format!(
                    "insert into pgcasbin.rule_{model}__g (member, role, dom) values {values}"
                ))
            };
            assert!(insert("('a', 'c', 'd1')").contains(&format!("rule_{model}__g_unique_parent")));
            assert_eq!(insert("('a', 'c', 'd2')"), "ok");
            assert!(insert("('x', 'y', '*')").contains("\"no_wildcard\""));
            let cycle = "\"acyclic\"";
            let closing = insert("('c', 'a', 'd1')");
            assert!(closing.contains(cycle), "{model}: {closing}");
            assert!(insert("('z', 'z', 'd1')").contains(cycle));
            assert!(insert("('p', 'q', 'd1'), ('q', 'p', 'd1')").contains(cycle));
            assert!(
                try_sql(&format!(
                    "update pgcasbin.rule_{model}__g set role = 'a' where member = 'b' and dom = 'd1'"
                ))
                .contains(cycle)
            );
            assert_eq!(insert("('c', 'r', 'd1'), ('r', 's', 'd1')"), "ok");
            assert!(pg_enforce_has_link(model, "a", "s", "d1"));
            assert!(!pg_enforce_has_link(model, "s", "a", "d1"));
            assert!(!pg_enforce_has_link(model, "a", "s", "d2"));
            assert_closure_matches_rebuild(model, "checked links");
        }
    }

    fn pg_enforce_has_link(model: &str, member: &str, role: &str, dom: &str) -> bool {
        bools(&format!(
            "select pgcasbin.has_link('{member}', '{role}', '{dom}', model => '{model}')"
        ))
    }

    /// A declared tree under random moves, inheritance stops and restores, new files, and
    /// statements of several links; moves into a member's own subtree are rejected.
    #[pg_test]
    fn closure_of_a_declared_tree_is_maintained_incrementally() {
        let mut reached = std::collections::HashMap::new();
        for (model, gtype, dom, level, leafy, deep) in [
            ("dtree", "g2", "", 64, false, false),
            ("dtree_dom", "g", ", 'd1'", 4, false, false),
            ("dtree_leafy", "g2", "", 64, true, false),
            ("dtree_dom_leafy", "g", ", 'd1'", 4, true, false),
            ("dtree_deep", "g2", "", 64, false, true),
            ("dtree_dom_deep", "g", ", 'd1'", 4, false, true),
            ("dtree_deep_leafy", "g2", "", 64, true, true),
            ("dtree_dom_deep_leafy", "g", ", 'd1'", 4, true, true),
        ] {
            let deep = if deep {
                "#[pg_casbin.hints] deep\n"
            } else {
                ""
            };
            let conf = RBAC_DOM
                .replace(
                    "g2 = _, _\n",
                    &format!("g2 = _, _\n#[pg_casbin.constraints] tree\n{deep}"),
                )
                .replace(
                    "g = _, _, _\n",
                    &format!("g = _, _, _\n#[pg_casbin.constraints] tree\n{deep}"),
                );
            let conf = if leafy { leafy_conf(&conf) } else { conf };
            let columns = if dom.is_empty() {
                "member, role"
            } else {
                "member, role, dom"
            };
            let links = format!("pgcasbin.rule_{model}__{gtype}");
            Spi::run(&format!(
                "select pgcasbin.create_model($c${conf}$c$, '{model}', {level});
                 insert into {links} ({columns})
                   select 'n' || k, 'n' || (k - 1) / 3{dom} from generate_series(1, 99) k"
            ))
            .unwrap();
            assert_closure_matches_rebuild(model, "load");
            let mut seed: u64 = 13;
            let mut next = |n: u64| {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (seed >> 33) % n
            };
            for step in 0..80 {
                let (node, to) = (1 + next(99), next(100));
                let sql = match next(5) {
                    0 | 1 => format!("update {links} set role = 'n{to}' where member = 'n{node}'"),
                    2 => format!("delete from {links} where member = 'n{node}'"),
                    3 => format!(
                        "insert into {links} ({columns}) select 'n{node}', 'n{to}'{dom}
                         where not exists (select 1 from {links} where member = 'n{node}')"
                    ),
                    _ => format!(
                        "insert into {links} ({columns}) values ('f{step}', 'n{to}'{dom}), ('g{step}', 'f{step}'{dom})"
                    ),
                };
                let outcome = try_sql(&sql);
                assert!(
                    outcome == "ok" || outcome.contains("\"acyclic\""),
                    "{model} step {step}: {sql}: {outcome}"
                );
                assert_closure_matches_rebuild(model, &format!("step {step}: {sql}"));
            }
            // Every variant replays the same changes: each must link the same nodes as the plain
            // tree of its role definition.
            let links = texts(&format!(
                "select coalesce(string_agg(a.n || '>' || b.n, ' ' order by a.n, b.n), '')
                 from (select 'n' || k n from generate_series(0, 99) k) a,
                      (select 'n' || k n from generate_series(0, 99) k) b
                 where a.n <> b.n
                 and pgcasbin.has_link(a.n, b.n, 'd1', gtype => '{gtype}', model => '{model}')"
            ));
            match reached.get(gtype) {
                Some(plain) => assert_eq!(&links, plain, "{model} links other nodes"),
                None => {
                    reached.insert(gtype, links);
                }
            }
        }
    }

    /// refresh_model rebuilds a lost role closure, keeping the model's rules and indexes.
    #[pg_test]
    fn refresh_model_rebuilds_what_is_derived() {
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
        Spi::run("delete from pgcasbin._role_closure_refresh__g").unwrap();
        assert!(!pg_enforce("refresh", &["bob", "data", "read"]));
        Spi::run("select pgcasbin.refresh_model('refresh')").unwrap();
        assert!(pg_enforce("refresh", &["bob", "data", "read"]));
        assert_eq!((indexes(), closure_rows("refresh")), before);
    }
}
