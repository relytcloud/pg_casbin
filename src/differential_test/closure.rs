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
        setup_with("wild", RBAC_DOM, "g, a1, a3, *", Some("*"));
        Spi::run("insert into pgcasbin.rule_wild__g values (default, 'a3', 'a4', 'd2')").unwrap();
        assert!(bools(
            "select pgcasbin.has_link('a1', 'a4', 'd2', model => 'wild')"
        ));
        assert_closure_matches_rebuild("wild", "a link below a wildcard one");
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
                for sql in m.closure_rebuild_stmt_iter(&g) {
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
