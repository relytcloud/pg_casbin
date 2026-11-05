//! Role closures kept by triggers, compared with a full rebuild.

use pgrx::prelude::*;

#[pg_schema]
mod tests {
    use super::super::*;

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

    /// Reflexive closure rows follow the values of `p.sub`, which `g(r.sub, p.sub)` joins: added
    /// with the first rule holding a value, dropped with the last, as a rebuild has them.
    #[pg_test]
    fn reflexive_closure_rows_follow_rules() {
        setup("reflexive", RBAC, "p, reader, data, read\ng, alice, reader");
        let reflexive = || {
            texts(
                "select member from pgcasbin.role_closure \
                 where model = 'reflexive' and depth = 0 order by 1",
            )
        };
        assert_eq!(reflexive(), ["", "reader"]);
        Spi::run(
            "select pgcasbin.add_policies(array[array['bob', 'data', 'write'], \
             array['bob', 'logs', 'write']], model => 'reflexive')",
        )
        .unwrap();
        assert!(pg_enforce("reflexive", &["bob", "data", "write"]));
        Spi::run(
            "select pgcasbin.update_policy(array['bob', 'data', 'write'], \
             array['carol', 'data', 'write'], model => 'reflexive')",
        )
        .unwrap();
        Spi::run(
            "insert into pgcasbin.rule_reflexive (ptype, v0, v1, v2) values ('p', 'dave', 'logs', 'read')",
        )
        .unwrap();
        // bob still holds a rule.
        assert_eq!(reflexive(), ["", "bob", "carol", "dave", "reader"]);
        Spi::run(
            "select pgcasbin.remove_policy(array['bob', 'logs', 'write'], model => 'reflexive')",
        )
        .unwrap();
        Spi::run("delete from pgcasbin.rule_reflexive where v0 = 'dave'").unwrap();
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
        Spi::run("select pgcasbin.add_role(array['a3', 'a4', 'd2'], model => 'wild')").unwrap();
        assert!(bools("select pgcasbin.has_link('a1', 'a4', 'd2', model => 'wild')"));
        assert_closure_matches_rebuild("wild", "a link below a wildcard one");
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
        Spi::run("delete from pgcasbin.role_closure where model = 'refresh'").unwrap();
        assert!(!pg_enforce("refresh", &["bob", "data", "read"]));
        Spi::run("select pgcasbin.refresh_model('refresh')").unwrap();
        assert!(pg_enforce("refresh", &["bob", "data", "read"]));
        assert_eq!((indexes(), closure_rows("refresh")), before);
    }
}
