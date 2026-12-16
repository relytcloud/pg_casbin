//! Role closures kept by triggers, compared with a full rebuild.

use pgrx::prelude::*;

#[pg_schema]
mod tests {
    use super::super::*;
    use crate::model::RoleFlags;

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
            assert!(has_link(model, "a1", "a4", "d2"));
            assert!(has_link(model, "a1", "a3", "d1"));
            assert!(!has_link(model, "a4", "a1", "d2"));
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
        let g_writes = || closure_writes("trunc").swap_remove(0);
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
            let m = crate::model::Model::cached(model).unwrap().unwrap();
            m.role_keys()
                .flat_map(|g| m.rebuild_stmt_iter(g))
                .for_each(|stmt| {
                    client.update(stmt.as_str(), None, &[]).unwrap();
                });
        });
        assert_eq!(maintained, closure_rows(model), "{model} after {step}");
    }

    /// When closures follow a test's statements: after each, or with
    /// `pgcasbin.defer_maintenance`, after a few of them, as at a commit.
    #[derive(Clone, Copy, PartialEq)]
    enum Maintenance {
        Immediate,
        Deferred,
    }

    impl Maintenance {
        /// Call once the models are loaded.
        fn begin(self) -> Rng {
            if self == Self::Deferred {
                Spi::run("set local pgcasbin.defer_maintenance = on").unwrap();
            }
            Rng(3)
        }

        /// Whether the closures are current now: always, or after the flush that ends a batch of
        /// one to a few statements.
        fn is_current(self, batches: &mut Rng) -> bool {
            let flush = self == Self::Deferred && batches.below(3) == 0;
            if flush {
                crate::roles::flush_deferred();
            }
            self == Self::Immediate || flush
        }
    }

    #[pg_test]
    fn closure_is_maintained_incrementally() {
        random_link_changes(Maintenance::Immediate);
    }

    #[pg_test]
    fn closure_is_maintained_at_commit() {
        random_link_changes(Maintenance::Deferred);
    }

    /// Random batches of role-link changes, with cycles, self links, a wildcard domain and a depth
    /// limit.
    fn random_link_changes(maintenance: Maintenance) {
        for (model, level, wildcard, conf) in [
            ("ivm", 3, "'*'", RBAC_DOM.to_owned()),
            ("ivm_plain", 10, "null", RBAC_DOM.to_owned()),
            ("ivm_leafy", 3, "'*'", leafy_conf(RBAC_DOM)),
            ("ivm_leafy_plain", 10, "null", leafy_conf(RBAC_DOM)),
        ] {
            Spi::run(&format!(
                "select pgcasbin.create_model($c${conf}$c$, '{model}', {level}, {wildcard})"
            ))
            .unwrap();
            let mut rng = Rng(7);
            let mut batches = maintenance.begin();
            for step in 0..80 {
                let (gtype, dom) = if rng.below(3) == 0 {
                    ("g2", None)
                } else {
                    ("g", Some(*rng.pick(&["d1", "d2", "*"])))
                };
                let (columns, dom_value, same_dom) = match dom {
                    Some(d) => (
                        "member, role, dom",
                        format!(", '{d}'"),
                        " and o.dom = r.dom",
                    ),
                    None => ("member, role", String::new(), ""),
                };
                let node = |rng: &mut Rng| format!("a{i}", i = rng.below(7));
                let leaf = format!("pgcasbin.rule_{model}__{gtype}");
                let stmt = match rng.below(9) {
                    0..=2 => {
                        let count = 1 + rng.below(4) as usize;
                        let values = std::iter::repeat_with(|| {
                            format!(
                                "('{member}', '{role}'{dom_value})",
                                member = node(&mut rng),
                                role = node(&mut rng)
                            )
                        })
                        .take(count)
                        .join(", ");
                        format!(
                            "insert into {leaf} ({columns}) values {values} on conflict do nothing"
                        )
                    }
                    3..=5 => format!(
                        "delete from {leaf} where member = '{member}'",
                        member = node(&mut rng)
                    ),
                    6 | 7 => format!(
                        "update {leaf} r set role = '{to}' \
                         where ctid = (select ctid from {leaf} where member = '{from}' limit 1) \
                         and not exists (select 1 from {leaf} o where o.member = r.member and o.role = '{to}'{same_dom})",
                        from = node(&mut rng),
                        to = node(&mut rng),
                    ),
                    _ => format!("truncate {leaf}"),
                };
                Spi::run(&stmt).unwrap();
                if maintenance.is_current(&mut batches) {
                    assert_closure_matches_rebuild(model, &format!("step {step}: {stmt}"));
                }
            }
            crate::roles::flush_deferred();
            assert_closure_matches_rebuild(model, "the last step");
            Spi::run("reset pgcasbin.defer_maintenance").unwrap();
            assert!(
                !closure_rows(model).is_empty(),
                "{model}: the random graph should not end empty"
            );
        }
    }

    #[pg_test]
    fn closure_of_a_tree_is_maintained_incrementally() {
        random_tree_changes(Maintenance::Immediate);
    }

    #[pg_test]
    fn closure_of_a_tree_is_maintained_at_commit() {
        random_tree_changes(Maintenance::Deferred);
    }

    /// A drive tree under random moves, inheritance stops and restores, and new files; most of the
    /// tree lies outside each change, so the closure update reuses it.
    fn random_tree_changes(maintenance: Maintenance) {
        Spi::run(&format!(
            "select pgcasbin.create_model($c${RBAC_DOM}$c$, 'tree', 64);
             insert into pgcasbin.rule_tree__g2 (member, role)
               select 'n' || k, 'n' || (k - 1) / 3 from generate_series(1, 299) k"
        ))
        .unwrap();
        assert_closure_matches_rebuild("tree", "load");
        let mut rng = Rng(11);
        let mut batches = maintenance.begin();
        for step in 0..60 {
            let (node, to) = (1 + rng.below(299), rng.below(300));
            let stmt = match rng.below(4) {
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
            Spi::run(&stmt).unwrap();
            if maintenance.is_current(&mut batches) {
                assert_closure_matches_rebuild("tree", &format!("step {step}: {stmt}"));
            }
        }
        crate::roles::flush_deferred();
        assert_closure_matches_rebuild("tree", "the last step");
    }

    /// Runs `stmt`, returning `ok` or the message of the error it raised, which rolls it back.
    fn try_sql(stmt: &str) -> String {
        Spi::run(
            "create or replace function pg_temp.try_sql(q text) returns text language plpgsql as $$
             begin execute q; return 'ok'; exception when others then return sqlerrm; end $$",
        )
        .unwrap();
        texts(&format!("select pg_temp.try_sql($q${stmt}$q$)")).swap_remove(0)
    }

    /// Links of a tree have one role per member in each domain, none in the wildcard domain, and
    /// no cycle, whether a statement writes one link or many.
    #[pg_test]
    fn tree_links_are_checked() {
        for (model, flags) in [
            ("tlinks", RoleFlags::TREE),
            ("tlinks_deep", RoleFlags::TREE | RoleFlags::DEEP),
        ] {
            let conf = RBAC_DOM.replace(
                "g = _, _, _\n",
                &format!(
                    "g = _, _, _\n{directives}",
                    directives = flags.directive_lines()
                ),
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
            assert!(has_link(model, "a", "s", "d1"));
            assert!(!has_link(model, "s", "a", "d1"));
            assert!(!has_link(model, "a", "s", "d2"));
            assert_closure_matches_rebuild(model, "checked links");
        }
    }

    fn has_link(model: &str, member: &str, role: &str, dom: &str) -> bool {
        bools(&format!(
            "select pgcasbin.has_link('{member}', '{role}', '{dom}', model => '{model}')"
        ))
    }

    /// Runs `stmts` with deferred maintenance and brings the closures up to date as their commit
    /// would, returning `ok` or the message of the error raised, which rolls all of them back.
    fn try_deferred(stmts: &[String]) -> String {
        let (context, owner) = unsafe {
            let outer = (pg_sys::CurrentMemoryContext, pg_sys::CurrentResourceOwner);
            pg_sys::BeginInternalSubTransaction(std::ptr::null());
            outer
        };
        let outcome = PgTryBuilder::new(|| {
            stmts.iter().for_each(|stmt| Spi::run(stmt).unwrap());
            crate::roles::flush_deferred();
            unsafe { pg_sys::ReleaseCurrentSubTransaction() };
            "ok".to_owned()
        })
        .catch_others(|error| {
            unsafe { pg_sys::RollbackAndReleaseCurrentSubTransaction() };
            match error {
                pg_sys::panic::CaughtError::PostgresError(report)
                | pg_sys::panic::CaughtError::ErrorReport(report)
                | pg_sys::panic::CaughtError::RustPanic {
                    ereport: report, ..
                } => report.message().to_owned(),
            }
        })
        .execute();
        unsafe {
            pg_sys::MemoryContextSwitchTo(context);
            pg_sys::CurrentResourceOwner = owner;
        }
        outcome
    }

    #[pg_test]
    fn closure_of_a_declared_tree_is_maintained_incrementally() {
        random_declared_tree_changes(Maintenance::Immediate);
    }

    #[pg_test]
    fn closure_of_a_declared_tree_is_maintained_at_commit() {
        random_declared_tree_changes(Maintenance::Deferred);
    }

    /// A declared tree under random moves, inheritance stops and restores, new files, and
    /// statements of several links; moves into a member's own subtree are rejected.
    fn random_declared_tree_changes(maintenance: Maintenance) {
        let mut reached = std::collections::HashMap::new();
        let (leafy, deep) = (RoleFlags::LEAFY, RoleFlags::DEEP);
        for (model, gtype, dom, level, hints) in [
            ("dtree", "g2", "", 64, RoleFlags::empty()),
            ("dtree_dom", "g", ", 'd1'", 4, RoleFlags::empty()),
            ("dtree_leafy", "g2", "", 64, leafy),
            ("dtree_dom_leafy", "g", ", 'd1'", 4, leafy),
            ("dtree_deep", "g2", "", 64, deep),
            ("dtree_dom_deep", "g", ", 'd1'", 4, deep),
            ("dtree_deep_leafy", "g2", "", 64, leafy | deep),
            ("dtree_dom_deep_leafy", "g", ", 'd1'", 4, leafy | deep),
        ] {
            let directives = (RoleFlags::TREE | hints).directive_lines();
            let conf = RBAC_DOM
                .replace("g2 = _, _\n", &format!("g2 = _, _\n{directives}"))
                .replace("g = _, _, _\n", &format!("g = _, _, _\n{directives}"));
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
            let mut rng = Rng(13);
            let mut batches = maintenance.begin();
            let mut batch = vec![];
            for step in 0..80 {
                let (node, to) = (1 + rng.below(99), rng.below(100));
                let stmt = match rng.below(5) {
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
                batch.push(stmt);
                if maintenance == Maintenance::Deferred && step < 79 && batches.below(3) > 0 {
                    continue;
                }
                let outcome = match maintenance {
                    Maintenance::Immediate => try_sql(&batch[0]),
                    Maintenance::Deferred => try_deferred(&batch),
                };
                assert!(
                    outcome == "ok" || outcome.contains("\"acyclic\""),
                    "{model} step {step}: {batch:?}: {outcome}"
                );
                assert_closure_matches_rebuild(model, &format!("step {step}: {batch:?}"));
                batch.clear();
            }
            Spi::run("reset pgcasbin.defer_maintenance").unwrap();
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
                 and (tablename like 'rule\\_refresh%' or tablename like '\\_role\\_closure\\_refresh%') \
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
