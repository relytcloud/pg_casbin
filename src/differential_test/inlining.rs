//! The planner hook's inlining of pgcasbin.enforce.

use pgrx::prelude::*;

#[pg_schema]
mod tests {
    use super::super::*;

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
        let query = "select id from inl_docs d where pgcasbin.enforce(array['alice', 'd1', d.id, 'read'], 'inl') order by id";
        let plan = texts(&format!("explain (costs off) {query}")).join("\n");
        assert!(
            !plan.contains("pgcasbin.enforce")
                && plan.contains("Join")
                && !plan.contains("(SubPlan"),
            "{plan}"
        );
        let called = query.replace("'inl')", "'inl' || '')");
        assert!(
            texts(&format!("explain (costs off) {called}"))
                .join("\n")
                .contains("pgcasbin.enforce")
        );
        assert_eq!(texts(query), ["doc1", "folder"]);
        assert_eq!(texts(query), texts(&called));
    }

    /// Few or many objects allowed, rows are decided as the function call decides them; denied
    /// objects stay out.
    #[pg_test]
    fn enforce_allows_few_and_many_objects() {
        setup(
            "few",
            RBAC_DOM,
            "p, reader, d1, f1, read, allow\np, reader, d1, 41, read, deny\n\
             p, admin, d1, all, read, allow\ng, alice, reader, d1\ng, root, admin, d1",
        );
        Spi::run(
            "create table few_docs as select g as id, g % 20 as folder from generate_series(1, 2000) g;
             alter table few_docs add primary key (id);
             insert into pgcasbin.rule_few__g2 (member, role)
               select id::text, 'f' || folder from few_docs
               union all
               select 'f' || f, 'all' from generate_series(0, 19) f;
             analyze few_docs;",
        )
        .unwrap();
        let query = |user: &str| {
            format!(
                "select id::text from few_docs d \
                 where pgcasbin.enforce(array['{user}', 'd1', d.id::text, 'read'], 'few') order by d.id"
            )
        };
        let alice: Vec<String> = (1..=2000)
            .filter(|i| i % 20 == 1 && *i != 41)
            .map(|i| i.to_string())
            .collect();
        assert_eq!(texts(&query("alice")), alice);
        assert_eq!(texts(&query("root")).len(), 2000);
    }

    /// With a priority effect, rows are decided as the function call decides them, whether the
    /// rules allow or deny most documents, by name, pattern or folder.
    #[pg_test]
    fn enforce_decides_rows_by_priority() {
        const CONF: &str = "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act, eft, priority
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = g(r.sub, p.sub) && r.act == p.act && (keyMatch(r.obj, p.obj) || g2(r.obj, p.obj))
";
        setup(
            "byd",
            CONF,
            "p, owner, doc:*, read, allow, 9\np, reader, folder:1, read, allow, 5\n\
             p, reader, doc:7, read, allow, 5\np, reader, doc:8, read, deny, 1\n\
             p, bob, doc:11, read, deny, 1\np, bob, folder:2, read, deny, 2\n\
             p, carol, doc:1*, read, allow, 5\np, dave, *, read, allow, 5\n\
             p, dave, doc:3, write, deny, 1\np, dave, folder:2, read, deny, 1\n\
             g, alice, reader\ng, bob, owner\ng, bob, reader",
        );
        Spi::run(
            "create table byd_docs as select g as id from generate_series(1, 40) g;
             insert into pgcasbin.rule_byd__g2 (member, role)
               select 'doc:' || id, 'folder:' || id % 4 from byd_docs;",
        )
        .unwrap();
        let query = |user: &str, model: &str| {
            format!(
                "select id::text from byd_docs d \
                 where pgcasbin.enforce(array['{user}', 'doc:' || d.id, 'read'], {model}) \
                 order by d.id"
            )
        };
        let users = ["alice", "bob", "carol", "dave", "erin"];
        let agree = || {
            for user in users {
                assert_eq!(
                    texts(&query(user, "'byd'")),
                    texts(&query(user, "'byd' || ''")),
                    "{user}"
                );
            }
        };
        agree();
        assert_eq!(texts(&query("alice", "'byd'")).len(), 11);
        assert_eq!(texts(&query("bob", "'byd'")).len(), 28);
    }

    /// A query returns the rows the function call allows, in their order, whatever it sorts,
    /// limits, joins and selects, and whether keys are NULL.
    #[pg_test]
    fn enforce_decides_under_sort_limit_and_join() {
        const CONF: &str = "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act, eft, priority
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = g(r.sub, p.sub) && r.act == p.act && (keyMatch(r.obj, p.obj) || g2(r.obj, p.obj))
";
        setup(
            "pf",
            CONF,
            "p, owner, doc:*, read, allow, 9\np, reader, folder:1, read, allow, 5\n\
             p, reader, doc:7, read, allow, 5\np, reader, doc:8, read, deny, 1\n\
             p, bob, doc:11, read, deny, 1\np, bob, folder:2, read, deny, 2\n\
             p, carol, doc:1*, read, allow, 5\np, everyone, *, list, allow, 5\n\
             p, everyone, folder:3, list, deny, 1\n\
             g, alice, reader\ng, bob, owner\ng, bob, reader\n\
             g, alice, everyone\ng, bob, everyone\ng, carol, everyone",
        );
        Spi::run(
            "create table pf_docs as
               select g as id, case when g % 9 > 0 then g::text end as key, g * 7 % 11 as rank
               from generate_series(1, 60) g;
             create table pf_folders as select g as id, g % 2 = 0 as open from generate_series(0, 3) g;
             insert into pgcasbin.rule_pf__g2 (member, role)
               select 'doc:' || id, 'folder:' || id % 4 from pf_docs;
             analyze pf_docs;",
        )
        .unwrap();
        let queries = |user: &str, model: &str| {
            let checks = format!(
                "pgcasbin.enforce(array['{user}', 'doc:' || d.key, 'read'], {model}) \
                 and pgcasbin.enforce(array['{user}', 'doc:' || d.key, 'list'], {model})"
            );
            [
                format!("select d.id::text from pf_docs d where {checks} order by d.id"),
                format!(
                    "select d.id::text from pf_docs d where d.rank > 1 and {checks} \
                     order by d.rank desc, d.id limit 5"
                ),
                format!(
                    "select d.id || ':' || d.rank from pf_docs d where {checks} \
                     order by d.rank, d.id desc limit 4 offset 3"
                ),
                format!("select d.id::text from pf_docs d where {checks} order by d.id limit 3"),
                format!(
                    "select d.id || ':' || f.id from pf_docs d join pf_folders f on f.id = d.id % 4 \
                     where f.open and {checks} order by d.rank, d.id limit 6"
                ),
                // A subquery reading the enclosing query, in its checks and its LIMIT.
                format!(
                    "select f.id || ':' || t.id from pf_folders f, lateral (\
                       select d.id from pf_docs d \
                       where d.id % 4 = f.id and {checks} order by d.id limit f.id + 1) t \
                     order by f.id, t.id"
                ),
                format!(
                    "select f.id || ':' || t.id from pf_folders f, lateral (\
                       select d.id from pf_docs d \
                       where pgcasbin.enforce(array['{user}', 'doc:' || d.key, \
                         case when f.open then 'read' else 'list' end], {model})) t \
                     order by f.id, t.id"
                ),
            ]
        };
        let agree = || {
            for user in ["alice", "bob", "carol", "dave"] {
                for (query, called) in queries(user, "'pf'")
                    .iter()
                    .zip(queries(user, "'pf' || ''"))
                {
                    assert_eq!(texts(query), texts(&called), "{user}: {query}");
                }
            }
        };
        agree();
        assert_eq!(texts(&queries("bob", "'pf'")[0]).len(), 26);
    }

    /// Where the matcher equates the key with rule columns or closure members, the allowed keys
    /// are read from the rules alone, for any expression of the rows.
    #[pg_test]
    fn enforce_reads_keys_from_the_rules() {
        const CONF: &str = "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act, eft, priority
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.act == p.act && (r.obj == p.obj || g2(r.obj, p.obj))
";
        let policy = "p, reader, folder:1, read, allow, 5\np, reader, doc:7, read, allow, 5\n\
             p, reader, doc:8, read, deny, 1\np, bob, doc:11, read, deny, 1\n\
             p, bob, folder:2, read, deny, 2\np, bob, doc:13, read, allow, 1\n\
             p, owner, folder:2, read, allow, 9\np, owner, folder:3, read, allow, 9\n\
             g, alice, reader\ng, bob, owner\ng, bob, reader";
        let effects = [
            ("kl_allow", "some(where (p.eft == allow))"),
            (
                "kl_deny",
                "some(where (p.eft == allow)) && !some(where (p.eft == deny))",
            ),
            ("kl_priority", "priority(p.eft) || deny"),
        ];
        Spi::run(
            "create table kl_docs as
               select g as id, case when g % 9 > 0 then 'doc:' || g end as key, g * 7 % 11 as rank
               from generate_series(1, 60) g;
             analyze kl_docs;",
        )
        .unwrap();
        for (model, effect) in effects {
            setup(
                model,
                &CONF.replace("some(where (p.eft == allow))", effect),
                policy,
            );
            Spi::run(&format!(
                "insert into pgcasbin.rule_{model}__g2 (member, role)
                   select 'doc:' || id, 'folder:' || id % 4 from kl_docs"
            ))
            .unwrap();
        }
        let queries = |user: &str, model: &str| {
            let check =
                |key: &str| format!("pgcasbin.enforce(array['{user}', {key}, 'read'], {model})");
            let row_check = check("d.key");
            [
                format!("select d.id::text from kl_docs d where {row_check} order by d.id"),
                format!("select d.id::text from kl_docs d where not {row_check} order by d.id"),
                format!("select d.id || ':' || {row_check} from kl_docs d order by d.id"),
                format!(
                    "select d.id::text from kl_docs d where {row_check} \
                     order by d.rank desc, d.id limit 5"
                ),
                format!(
                    "select d.id::text from kl_docs d where d.rank > 3 or {row_check} order by d.id"
                ),
                // Keys that the query's own rows do not have: of an aggregate and of a subquery.
                format!(
                    "select d.rank::text from kl_docs d group by d.rank having {aggregate_check} \
                     order by d.rank",
                    aggregate_check = check("min(d.key)")
                ),
                format!(
                    "select d.id::text from kl_docs d where {subquery_check} order by d.id",
                    subquery_check =
                        check("(select max(o.key) from kl_docs o where o.rank = d.rank)")
                ),
                // Keys of an enclosing query, with a key of the subquery and alone.
                format!(
                    "select d.id::text from kl_docs d where exists (\
                       select from unnest(array['nobody', '{user}']) s \
                       where pgcasbin.enforce(array[s, d.key, 'read'], {model})) order by d.id"
                ),
                format!(
                    "select d.id::text from kl_docs d where (select {row_check}) order by d.id"
                ),
                format!(
                    "select d.id::text from kl_docs d where {row_check} order by d.id for update"
                ),
                format!(
                    "with updated as (update kl_docs d set rank = d.rank where {row_check} \
                       returning d.id) select id::text from updated order by id"
                ),
            ]
        };
        for (model, _) in effects {
            let inlined = format!("'{model}'");
            let called = format!("'{model}' || ''");
            for user in ["alice", "bob", "carol"] {
                for (query, called) in queries(user, &inlined).iter().zip(queries(user, &called)) {
                    assert_eq!(texts(query), texts(&called), "{user}: {query}");
                }
            }
            let query = &queries("bob", &inlined)[0];
            assert!(!texts(query).is_empty(), "{query}");
            // The rows are read once: there is no key domain.
            let plan = texts(&format!("explain (costs off) {query}")).join("\n");
            assert_eq!(plan.matches("kl_docs").count(), 1, "{plan}");
            assert!(
                plan.contains("Join") && !plan.contains("(SubPlan"),
                "{plan}"
            );
            // With a key of an enclosing query the allowed keys are still read once: hashed.
            let query = &queries("bob", &inlined)[7];
            let plan = texts(&format!("explain (costs off) {query}")).join("\n");
            assert!(
                !plan.contains("pgcasbin.enforce") && !plan.contains("(SubPlan"),
                "{plan}"
            );
        }

        // The subject's roles in the rule's domain, and objects in the folders of a leafy
        // role definition.
        const DOMAINS: &str = "
[request_definition]
r = sub, dom, obj, act
[policy_definition]
p = sub, dom, obj, act, eft
[role_definition]
g = _, _, _
g2 = _, _
#[pg_casbin.hints] leafy
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub, p.dom) && r.dom == p.dom && (r.obj == p.obj || g2(r.obj, p.obj)) && r.act == p.act
";
        setup(
            "kl_dom",
            DOMAINS,
            "p, reader, d1, folder:1, read, allow\np, reader, d1, doc:5, read, deny\n\
             p, alice, d1, doc:6, read, allow\np, reader, d2, folder:2, read, allow\n\
             p, root, d1, area, read, allow\n\
             g, alice, reader, d1\ng, bob, reader, d2\ng, bob, root, d1\n\
             g2, folder:0, area\ng2, folder:3, area",
        );
        Spi::run(
            "insert into pgcasbin.rule_kl_dom__g2 (member, role)
               select 'doc:' || id, 'folder:' || id % 4 from kl_docs",
        )
        .unwrap();
        let counts = |model: &str| {
            texts(&format!(
                "select u || d || ':' || (\
                   select count(*) from kl_docs k \
                   where pgcasbin.enforce(array[u, d, k.key, 'read'], {model})) || ':' || (\
                   select count(*) from kl_docs k \
                   where pgcasbin.enforce(\
                     array[u, 'd' || 1 + k.id % 2, k.key, 'read'], {model})) \
                 from (values ('alice'), ('bob'), ('carol')) users(u), \
                   (values ('d1'), ('d2')) domains(d) order by 1"
            ))
        };
        assert_eq!(counts("'kl_dom'"), counts("'kl_dom' || ''"));
        assert_eq!(counts("'kl_dom'")[0], "aliced1:13:1");
    }

    /// Decided by joins for the distinct keys of all its rows, a query returns the rows the
    /// function call allows: through every arm of the matcher, by priority, for NULL keys and
    /// without rules.
    #[pg_test]
    fn enforce_unnests_as_the_function_decides() {
        const ARMS: &str = "
[request_definition]
r = sub, obj, act, parent
[policy_definition]
p = sub, obj, act, eft, priority
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = (g(r.sub, p.sub) || r.sub == \"root\") && (r.act == p.act || r.sub == \"root\") && (keyMatch(r.obj, p.obj) || g2(r.obj, p.obj) || (r.parent != \"\" && g2(r.parent, p.obj)) || r.sub == \"root\")
";
        const EQUAL: &str = "
[request_definition]
r = sub, obj, act, parent
[policy_definition]
p = sub, obj, act, eft, priority
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
";
        const USERS: [&str; 6] = ["alice", "bob", "carol", "dave", "eve", "root"];
        setup("arms", ARMS, "");
        setup("equal", EQUAL, "");
        Spi::run(
            "create table un_docs as
               select g as id, case when g % 9 > 0 then g::text end as key, g * 7 % 11 as rank
               from generate_series(1, 60) g;
             analyze un_docs;",
        )
        .unwrap();
        let queries = |user: &str, model: &str| {
            let check = |act: &str| {
                format!(
                    "pgcasbin.enforce(array['{user}', 'doc:' || d.key, '{act}', 'folder:9'], {model})"
                )
            };
            let (read, list) = (check("read"), check("list"));
            [
                format!("select count(*)::text from un_docs d where {read}"),
                format!("select count(*)::text from un_docs d where {read} and {list}"),
                format!("select d.id::text from un_docs d where {read} order by d.id"),
                format!(
                    "select d.id::text from un_docs d where d.id <= 2 and {read} order by d.id"
                ),
                format!("select count(*)::text from (select from un_docs d where {read}) allowed"),
                format!(
                    "select d.rank || ':' || count(*) from un_docs d where {read} \
                     group by d.rank having count(*) > 1 order by d.rank"
                ),
                format!(
                    "select d.id::text from un_docs d where {read} and {list} \
                     order by d.rank, d.id limit 5"
                ),
                // Where NULL is not false: negated, selected, and under OR.
                format!("select d.id::text from un_docs d where not {read} order by d.id"),
                format!("select d.id || ':' || {read} from un_docs d order by d.id"),
                format!(
                    "select d.id::text from un_docs d where {read} or d.rank = 3 order by d.id"
                ),
                // In a join condition, of an outer join as well.
                format!(
                    "select r.rank || ':' || count(d.id) from generate_series(0, 10) r(rank) \
                     left join un_docs d on d.rank = r.rank and {read} group by r.rank order by r.rank"
                ),
                format!(
                    "select count(*)::text from un_docs d join un_docs e on e.id = d.id + 1 and {read}"
                ),
            ]
        };
        let agree = |model: &str| {
            let (inlined, called) = (format!("'{model}'"), format!("'{model}' || ''"));
            for user in USERS {
                for (query, called) in queries(user, &inlined).iter().zip(queries(user, &called)) {
                    assert_eq!(texts(query), texts(&called), "{user}: {query}");
                }
            }
            Spi::run(&format!(
                "prepare un_count(text) as select count(*)::text from un_docs d \
                   where pgcasbin.enforce(array[$1, 'doc:' || d.key, 'read', 'folder:9'], {inlined});
                 set local plan_cache_mode = force_generic_plan;"
            ))
            .unwrap();
            for user in USERS {
                assert_eq!(
                    texts(&format!("execute un_count('{user}')")),
                    texts(&queries(user, &called)[0]),
                    "{user}"
                );
            }
            Spi::run("deallocate un_count; reset plan_cache_mode;").unwrap();
        };
        let agree_on_both_models = || {
            agree("arms");
            agree("equal");
        };
        // Without rules the matcher sees an empty rule, which allows root alone.
        agree_on_both_models();
        assert_eq!(texts(&queries("root", "'arms'")[0]), ["54"]);
        let policy = "p, owner, doc:*, read, allow, 9\np, reader, folder:1, read, allow, 5\n\
             p, reader, doc:7, read, allow, 5\np, reader, doc:8, read, deny, 1\n\
             p, bob, doc:11, read, deny, 1\np, bob, folder:2, read, deny, 2\n\
             p, bob, doc:12, read, deny, 9\np, bob, doc:13, read, allow, 8\n\
             p, carol, doc:1*, read, allow, 5\np, carol, doc:15, read, deny, 5\n\
             p, eve, area:1, read, allow, 3\np, eve, doc:5, read, deny, 1\n\
             p, eve, doc:6, read, deny, 7\np, eve, folder:3, read, deny, 2\n\
             p, everyone, *, list, allow, 5\np, everyone, folder:3, list, deny, 1";
        load("equal", policy);
        load(
            "arms",
            &format!(
                "{policy}\ng, alice, reader\ng, bob, owner\ng, bob, reader\n\
                 g, alice, everyone\ng, bob, everyone\ng, carol, everyone\ng, eve, everyone\n\
                 g2, folder:9, area:1"
            ),
        );
        Spi::run(
            "insert into pgcasbin.rule_arms__g2 (member, role)
               select 'doc:' || id, 'folder:' || id % 4 from un_docs",
        )
        .unwrap();
        agree_on_both_models();
        assert_eq!(texts(&queries("bob", "'arms'")[0]), ["39"]);
        assert_eq!(texts(&queries("bob", "'equal'")[0]), ["1"]);
        for model in ["'arms'", "'equal'"] {
            for query in &queries("bob", model)[..3] {
                let plan = texts(&format!("explain (costs off) {query}")).join("\n");
                assert!(plan.contains("Join") && !plan.contains("SubPlan"), "{plan}");
            }
        }
    }

    /// Without rules the empty rule decides, matching '' fields and what the closures link with
    /// '': as a literal, a parameter or a key, a field is decided as the function call decides.
    #[pg_test]
    fn enforce_reads_the_empty_rule_where_it_may_match() {
        const MATCHERS: [(&str, &str); 2] = [
            (
                "linked",
                "g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act",
            ),
            (
                "pattern",
                "g(r.sub, p.sub) && keyMatch(r.obj, p.obj) && (r.act == p.act || p.act == \"*\")",
            ),
        ];
        const EFFECTS: [(&str, &str); 4] = [
            ("allow", "some(where (p.eft == allow))"),
            (
                "deny",
                "some(where (p.eft == allow)) && !some(where (p.eft == deny))",
            ),
            ("priority", "priority(p.eft) || deny"),
            ("override", "!some(where (p.eft == deny))"),
        ];
        const FIELDS: [&str; 4] = ["''", "'alice'", "'read'", "null"];
        Spi::run(
            "create table er_docs (key text);
             insert into er_docs values ('doc'), ('folder'), (''), ('other'), (null);
             create table er_requests (sub text, act text);
             insert into er_requests select s, a
               from unnest(array['', 'alice', 'bob', null]) s, unnest(array['', 'read', null]) a;",
        )
        .unwrap();
        let models = MATCHERS
            .iter()
            .cartesian_product(EFFECTS)
            .map(|((matcher_name, matcher), (effect_name, effect))| {
                let model = format!("er_{matcher_name}_{effect_name}");
                setup(
                    &model,
                    &format!(
                        "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act, eft, priority
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = {effect}
[matchers]
m = {matcher}
"
                    ),
                    "",
                );
                Spi::run(&format!(
                    "insert into pgcasbin.rule_{model}__g (member, role) values ('alice', '');
                     insert into pgcasbin.rule_{model}__g2 (member, role) values ('doc', '');"
                ))
                .unwrap();
                model
            })
            .collect_vec();
        let queries = |model: &str, sub: &str, act: &str| {
            let check = format!("pgcasbin.enforce(array[{sub}, d.key, {act}], {model})");
            let key = "coalesce(d.key, 'NULL')";
            [
                format!("select {key} from er_docs d where {check} order by 1"),
                format!("select {key} from er_docs d where not {check} order by 1"),
                format!("select {key} || ':' || {check} from er_docs d order by 1"),
            ]
        };
        let agree = |model: &str| {
            let (inlined, called) = (format!("'{model}'"), format!("'{model}' || ''"));
            for (sub, act) in FIELDS.iter().cartesian_product(FIELDS) {
                for (query, called) in queries(&inlined, sub, act)
                    .iter()
                    .zip(queries(&called, sub, act))
                {
                    assert_eq!(texts(query), texts(&called), "{query}");
                }
            }
            let of_requests = |model: &str| {
                format!(
                    "select r.sub || '/' || r.act || '/' || d.key from er_requests r, er_docs d \
                     where pgcasbin.enforce(array[r.sub, d.key, r.act], {model}) order by 1"
                )
            };
            assert_eq!(texts(&of_requests(&inlined)), texts(&of_requests(&called)));
            Spi::run(&format!(
                "prepare er_keys(text, text) as select d.key from er_docs d \
                   where pgcasbin.enforce(array[$1, d.key, $2], {inlined}) order by 1;
                 set local plan_cache_mode = force_generic_plan;"
            ))
            .unwrap();
            for (sub, act) in FIELDS.iter().cartesian_product(FIELDS) {
                assert_eq!(
                    texts(&format!("execute er_keys({sub}, {act})")),
                    texts(&queries(&called, sub, act)[0]),
                    "{model}: {sub}, {act}"
                );
            }
            Spi::run("deallocate er_keys; reset plan_cache_mode;").unwrap();
        };
        for model in &models {
            agree(model);
        }
        // alice is linked with the empty rule's subject, and doc with its object.
        assert_eq!(
            texts(&queries("'er_linked_allow'", "'alice'", "''")[0]),
            ["", "doc"]
        );
        assert_eq!(
            texts(&queries("'er_pattern_priority'", "''", "''")[0]),
            [""]
        );
        // A literal that is not '' leaves the rule table's arm alone.
        let plan = texts(&format!(
            "explain (costs off) {query}",
            query = queries("'er_linked_allow'", "'alice'", "'read'")[0]
        ))
        .join("\n");
        assert!(
            !plan.contains("Append") && !plan.contains("InitPlan"),
            "{plan}"
        );
        for model in &models {
            load(
                model,
                "p, , folder, , allow, 2\np, alice, folder, read, deny, 1\np, , , read, allow, 3",
            );
            agree(model);
        }
    }

    /// The keys of a key domain are equated with rule and closure columns byte by byte, whatever
    /// the collation of their own column, and through the indexes of those columns.
    #[pg_test]
    fn enforce_equates_keys_through_the_column_indexes() {
        const CONF: &str = "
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
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && r.act == p.act && (keyMatch(r.obj, p.obj) || g2(r.obj, p.obj))
";
        let policy = "p, reader, d1, doc:7, read, allow\np, reader, d1, DOC:8, read, allow\n\
             p, reader, d1, doc:9, read, deny\np, reader, d1, doc:9*, read, allow\n\
             p, reader, D1, doc:7, read, deny\np, reader, d2, Folder, read, allow\n\
             p, reader, d1, , read, allow\n\
             g, alice, reader, d1\ng, alice, reader, d2\ng, ALICE, reader, D1\n\
             g2, doc:1, Folder\ng2, DOC:2, folder";
        setup("eq_deny", CONF, policy);
        setup(
            "eq_override",
            &CONF.replace("some(where (p.eft == allow)) && ", ""),
            policy,
        );
        Spi::run(
            "create collation eq_nocase (provider = icu, locale = 'und-u-ks-level2', deterministic = false);
             create table eq_docs (key text collate eq_nocase, dom text collate eq_nocase);
             insert into eq_docs select k, d
               from unnest(array['doc:7', 'DOC:7', 'doc:8', 'DOC:8', 'doc:9', 'doc:91', 'Doc:91',
                                 'doc:1', 'DOC:1', 'doc:2', 'DOC:2', '', null]) k,
                 unnest(array['d1', 'D1', 'd2', '', null]) d;
             analyze eq_docs;",
        )
        .unwrap();
        let queries = |model: &str| {
            let check = |sub: &str, dom: &str| {
                format!("pgcasbin.enforce(array[{sub}, {dom}, d.key, 'read'], {model})")
            };
            let row = "coalesce(d.key collate \"C\", 'NULL') || '/' || coalesce(d.dom, 'NULL')";
            [
                check("'alice'", "'d1'"),
                check("'ALICE'", "'D1'"),
                check("'alice'", "d.dom"),
                check("'ALICE'", "d.dom"),
            ]
            .map(|check| {
                [
                    format!("select {row} from eq_docs d where {check} order by 1"),
                    format!("select {row} || ':' || {check} from eq_docs d order by 1"),
                ]
            })
            .concat()
        };
        for model in ["eq_deny", "eq_override"] {
            let (inlined, called) = (format!("'{model}'"), format!("'{model}' || ''"));
            for (query, called) in queries(&inlined).iter().zip(queries(&called)) {
                assert_eq!(texts(query), texts(&called), "{query}");
            }
        }
        assert_eq!(
            texts(&queries("'eq_deny'")[4]),
            ["/d1", "DOC:8/d1", "doc:1/d2", "doc:7/d1", "doc:91/d1"]
        );
        // Many rules of one role: the keys reach theirs by the index on the object.
        Spi::run(
            "insert into pgcasbin.rule_eq_deny__p (sub, dom, obj, act, eft)
               select 'reader', 'd1', 'item:' || g, 'read', 'allow' from generate_series(1, 5000) g;
             analyze pgcasbin.rule_eq_deny__p;",
        )
        .unwrap();
        let plan = texts(&format!(
            "explain (costs off) {query}",
            query = queries("'eq_deny'")[0].replace(" where ", " where d.key = 'doc:7' and ")
        ))
        .join("\n");
        assert!(
            plan.lines()
                .any(|line| line.contains("Index Cond") && line.contains("obj = ")),
            "{plan}"
        );
    }

    /// The first matching rule decides a key, by priority and by the level of its subject, with
    /// the keys read from the rules or from a key domain, and a subject that is one of several
    /// values.
    #[pg_test]
    fn enforce_orders_matches_as_the_function_does() {
        let conf = |policy_fields: &str, effect: &str, matcher: &str| {
            format!(
                "
[request_definition]
r = sub, obj, act
[policy_definition]
p = {policy_fields}
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = {effect}
[matchers]
m = {matcher}
"
            )
        };
        let by_level = "p, root, data1, read, deny\np, admin, data1, read, deny\n\
             p, editor, data1, read, deny\np, subscriber, data1, read, allow\n\
             p, jane, data1, read, allow\np, alice, data*, read, allow\n\
             p, admin, data2, read, allow\np, alice, data2, read, deny\n\
             g, admin, root\ng, editor, admin\ng, subscriber, admin\n\
             g, jane, editor\ng, alice, subscriber";
        let by_priority = "p, *, data1, read, allow, 9\np, *, data*, read, deny, 7\n\
             p, editor, data1, read, deny, 5\np, jane, data1, read, allow, 3\n\
             p, alice, folder, read, allow, 8\np, *, data3, read, allow, \n\
             g, jane, editor\ng, alice, editor\ng2, data2, folder\ng2, data3, folder";
        let models = [
            (
                "om_level",
                "sub, obj, act, eft",
                "subjectPriority(p.eft) || deny",
                "g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act",
                by_level,
            ),
            (
                "om_level_pattern",
                "sub, obj, act, eft",
                "subjectPriority(p.eft) || deny",
                "g(r.sub, p.sub) && keyMatch(r.obj, p.obj) && r.act == p.act",
                by_level,
            ),
            (
                "om_any",
                "sub, obj, act, eft, priority",
                "priority(p.eft) || deny",
                "(p.sub == \"*\" || g(r.sub, p.sub)) && r.act == p.act && (r.obj == p.obj || g2(r.obj, p.obj))",
                by_priority,
            ),
            (
                "om_any_pattern",
                "sub, obj, act, eft, priority",
                "priority(p.eft) || deny",
                "(p.sub == \"*\" || g(r.sub, p.sub)) && r.act == p.act && (keyMatch(r.obj, p.obj) || g2(r.obj, p.obj))",
                by_priority,
            ),
        ];
        Spi::run(
            "create table om_docs (key text);
             insert into om_docs values ('data1'), ('data2'), ('data3'), ('data'), ('other'), (''), (null);",
        )
        .unwrap();
        let decisions = |user: &str, model: &str| {
            texts(&format!(
                "select coalesce(d.key, 'NULL') || ':' || pgcasbin.enforce(array[u.sub, d.key, 'read'], {model}) \
                   || ':' || ((d.key in (select o.key from om_docs o \
                     where pgcasbin.enforce(array['{user}', o.key, 'read'], {model}))) is true) \
                 from om_docs d, (values ('{user}')) u(sub) order by 1"
            ))
        };
        for (model, policy_fields, effect, matcher, policy) in models {
            setup(model, &conf(policy_fields, effect, matcher), "");
            for loaded in [false, true] {
                if loaded {
                    load(model, policy);
                }
                for user in ["root", "admin", "jane", "alice", "nobody", "*", ""] {
                    assert_eq!(
                        decisions(user, &format!("'{model}'")),
                        decisions(user, &format!("'{model}' || ''")),
                        "{model}: {user}"
                    );
                }
            }
        }
        assert_eq!(
            decisions("alice", "'om_level'"),
            [
                ":false:false",
                "NULL:false:false",
                "data1:true:true",
                "data2:false:false",
                "data3:false:false",
                "data:false:false",
                "other:false:false"
            ]
        );
        assert_eq!(
            decisions("jane", "'om_any_pattern'")[2..5],
            ["data1:true:true", "data2:false:false", "data3:false:false"]
        );
    }

    /// Calls on one key that an OR joins decide as the function does, wherever the OR is, with
    /// NULL and '' fields, and are one semi-join where they filter rows.
    #[pg_test]
    fn enforce_of_one_key_under_or_is_one_semi_join() {
        const CONF: &str = "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act, eft
[role_definition]
g = _, _
[policy_effect]
e = {effect}
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
";
        let policy = "p, alice, doc1, read, allow\np, editor, doc2, write, allow\n\
             p, editor, doc3, read, allow\np, alice, doc3, read, deny\n\
             p, bob, doc4, write, allow\np, alice, , read, allow\n\
             g, alice, editor";
        setup(
            "or_allow",
            &CONF.replace("{effect}", "some(where (p.eft == allow))"),
            policy,
        );
        setup(
            "or_deny",
            &CONF.replace(
                "{effect}",
                "some(where (p.eft == allow)) && !some(where (p.eft == deny))",
            ),
            policy,
        );
        setup(
            "or_empty",
            &CONF.replace("{effect}", "!some(where (p.eft == deny))"),
            "",
        );
        Spi::run(
            "create table or_docs (key text, other text);
             insert into or_docs values ('doc1', 'doc2'), ('doc2', 'doc9'), ('doc3', 'doc3'),
               ('doc4', null), ('doc9', 'doc1'), ('', 'doc9'), (null, 'doc1'), (null, null);",
        )
        .unwrap();
        let call = |model: &str, forced: bool, user: &str, key: &str, act: &str| {
            format!(
                "pgcasbin.enforce(array[{user}, {key}, {act}], '{model}'{forced})",
                forced = if forced { " || ''" } else { "" }
            )
        };
        let users = [
            "'alice'",
            "'bob'",
            "''",
            "(select 'alice')",
            "(select null::text)",
        ];
        let disjunctions = |forced: bool, user: &str| {
            let call = |model, key, act| call(model, forced, user, key, act);
            [
                format!(
                    "{read} or {write}",
                    read = call("or_allow", "d.key", "'read'"),
                    write = call("or_allow", "d.key", "'write'")
                ),
                format!(
                    "{allow} or {deny} or {empty} or d.other = 'doc9'",
                    allow = call("or_allow", "d.key", "'write'"),
                    deny = call("or_deny", "d.key", "'read'"),
                    empty = call("or_empty", "d.key", "''")
                ),
                format!(
                    "{of_key} or {of_other} or {of_null}",
                    of_key = call("or_deny", "d.key", "'read'"),
                    of_other = call("or_allow", "d.other", "'read'"),
                    of_null = call("or_allow", "d.key", "null")
                ),
                format!(
                    "not ({read} or {write})",
                    read = call("or_deny", "d.key", "'read'"),
                    write = call("or_deny", "d.key", "'write'")
                ),
            ]
        };
        let decisions = |disjunction: &str| {
            texts(&format!(
                "select concat_ws(':', coalesce(d.key, 'NULL'), coalesce(d.other, 'NULL'), \
                   coalesce(({disjunction})::text, 'NULL'), \
                   exists (select from or_docs f where f.ctid = d.ctid and ({disjunction}))) \
                 from or_docs d order by 1"
            ))
        };
        for user in users {
            for (inlined, forced) in disjunctions(false, user)
                .iter()
                .zip(disjunctions(true, user))
            {
                assert_eq!(decisions(inlined), decisions(&forced), "{inlined}");
            }
        }
        assert_eq!(
            texts(&format!(
                "select d.key from or_docs d where {disjunction} order by 1",
                disjunction = disjunctions(false, "'alice'")[0]
            )),
            ["", "doc1", "doc2", "doc3"]
        );
        let plan = texts(&format!(
            "explain (costs off) select d.key from or_docs d where {disjunction}",
            disjunction = disjunctions(false, "'alice'")[0]
        ))
        .join("\n");
        assert!(
            plan.contains("Semi Join") && !plan.contains("SubPlan"),
            "{plan}"
        );
    }

    /// Calls on one key that an AND joins decide as the function does, wherever the AND is, with
    /// NULL and '' fields, and those that read a key domain are one semi-join reading it once,
    /// each deciding the keys that the one before it allows.
    #[pg_test]
    fn enforce_of_one_key_under_and_is_one_semi_join() {
        const CONF: &str = "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act, eft, priority
[role_definition]
g = _, _
[policy_effect]
e = {effect}
[matchers]
m = g(r.sub, p.sub) && {object} && r.act == p.act
";
        let policy = "p, alice, doc*, read, allow, 5\np, alice, doc3, read, deny, 1\n\
             p, editor, doc2, write, allow, 5\np, bob, doc1*, read, allow, 5\n\
             p, bob, *, write, deny, 1\np, alice, , read, allow, 5\n\
             p, all, *, read, allow, 5\np, all, *, write, allow, 5\n\
             g, alice, editor";
        for (model, effect, object) in [
            (
                "and_allow",
                "some(where (p.eft == allow))",
                "keyMatch(r.obj, p.obj)",
            ),
            (
                "and_deny",
                "some(where (p.eft == allow)) && !some(where (p.eft == deny))",
                "keyMatch(r.obj, p.obj)",
            ),
            (
                "and_override",
                "!some(where (p.eft == deny))",
                "keyMatch(r.obj, p.obj)",
            ),
            (
                "and_priority",
                "priority(p.eft) || deny",
                "keyMatch(r.obj, p.obj)",
            ),
            (
                "and_exact",
                "some(where (p.eft == allow))",
                "r.obj == p.obj",
            ),
        ] {
            let conf = CONF.replace("{effect}", effect).replace("{object}", object);
            setup(model, &conf, policy);
        }
        Spi::run(
            "create table and_docs (key text, other text);
             insert into and_docs values ('doc1', 'doc2'), ('doc2', 'doc9'), ('doc3', 'doc3'),
               ('doc10', null), ('other', 'doc1'), ('', 'doc9'), (null, 'doc1'), (null, null);
             create table and_many as
               select 'doc' || g as key, 'doc' || g % 7 as other from generate_series(1, 3000) g;
             analyze and_docs, and_many;",
        )
        .unwrap();
        let call = |model: &str, forced: bool, user: &str, key: &str, act: &str| {
            format!(
                "pgcasbin.enforce(array[{user}, {key}, {act}], '{model}'{forced})",
                forced = if forced { " || ''" } else { "" }
            )
        };
        let users = [
            "'alice'",
            "'bob'",
            "'all'",
            "'nobody'",
            "''",
            "(select 'alice')",
            "(select null::text)",
        ];
        let conjunctions = |forced: bool, user: &str| {
            let call = |model, key, act| call(model, forced, user, key, act);
            [
                format!(
                    "{allow} and {deny}",
                    allow = call("and_allow", "d.key", "'read'"),
                    deny = call("and_deny", "d.key", "'read'")
                ),
                format!(
                    "{deny_override} and d.other is distinct from 'doc9' and ({priority} and {allow})",
                    deny_override = call("and_override", "d.key", "'write'"),
                    priority = call("and_priority", "d.key", "'read'"),
                    allow = call("and_allow", "d.key", "'read'")
                ),
                format!(
                    "{priority} and {other_priority}",
                    priority = call("and_priority", "d.key", "'read'"),
                    other_priority = call("and_priority", "d.key", "'write'")
                ),
                format!(
                    "not ({deny} and {deny_override})",
                    deny = call("and_deny", "d.key", "'read'"),
                    deny_override = call("and_override", "d.key", "'write'")
                ),
                format!(
                    "{of_key} and {of_other}",
                    of_key = call("and_allow", "d.key", "'read'"),
                    of_other = call("and_allow", "d.other", "'read'")
                ),
                format!(
                    "{among_rows} and {from_rules}",
                    among_rows = call("and_deny", "d.key", "'read'"),
                    from_rules = call("and_exact", "d.key", "'read'")
                ),
                format!(
                    "{priority} and {of_null}",
                    priority = call("and_priority", "d.key", "'read'"),
                    of_null = call("and_override", "d.key", "null")
                ),
            ]
        };
        let decisions = |conjunction: &str| {
            texts(&format!(
                "select concat_ws(':', coalesce(d.key, 'NULL'), coalesce(d.other, 'NULL'), \
                   coalesce(({conjunction})::text, 'NULL'), \
                   exists (select from and_docs f where f.ctid = d.ctid and ({conjunction}))) \
                 from and_docs d order by 1"
            ))
        };
        for user in users {
            for (inlined, forced) in conjunctions(false, user)
                .iter()
                .zip(conjunctions(true, user))
            {
                assert_eq!(decisions(inlined), decisions(&forced), "{inlined}");
            }
        }
        let alice = conjunctions(false, "'alice'");
        assert_eq!(
            texts(&format!(
                "select d.key from and_docs d where {conjunction} order by 1",
                conjunction = alice[0]
            )),
            ["", "doc1", "doc10", "doc2"]
        );
        let plans = alice.each_ref().map(|conjunction| {
            texts(&format!(
                "explain (costs off) select d.key from and_many d where {conjunction}"
            ))
        });
        // The query, and each key domain: a check that selects its keys reads it in one of two
        // ways.
        let scans = plans.each_ref().map(|plan| {
            plan.iter()
                .filter(|line| line.contains("Scan on and_many"))
                .count()
        });
        assert_eq!(scans[..6], [3, 2, 3, 3, 5, 3], "{plans:#?}");
        for plan in &plans[..4] {
            let plan = plan.join("\n");
            assert!(
                plan.matches("CTE keys").count() + plan.matches("CTE enforce1_p_keys").count() == 1
                    && plan.contains("CTE Scan on enforce1_p_allowed keys")
                    && !plan.contains("Materialize"),
                "{plan}"
            );
        }
    }

    /// The arms of a check read its rules from one CTE, which decides as the function does and
    /// stays part of each arm: a lookup of one key reads the rules of that key by an index.
    /// Checks of one key share the CTEs that are the same.
    #[pg_test]
    fn enforce_arms_share_the_rules_of_a_check() {
        const CONF: &str = "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act, eft, priority
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = {effect}
[matchers]
m = g(r.sub, p.sub) && (r.act == p.act || p.act == \"*\" || g2(r.act, p.act)) && keyMatch(r.obj, p.obj)
";
        let policy = "p, staff, doc1*, read, allow, 5\np, staff, doc12, read, deny, 1\n\
             p, staff, doc2*, *, allow, 5\np, staff, doc3*, view, allow, 5\n\
             p, bob, *, view, deny, 1\np, bob, doc4*, read, allow, 5\n\
             g, alice, staff\ng2, read, view";
        let models = [
            ("shared_allow", "some(where (p.eft == allow))"),
            (
                "shared_deny",
                "some(where (p.eft == allow)) && !some(where (p.eft == deny))",
            ),
            ("shared_override", "!some(where (p.eft == deny))"),
            ("shared_priority", "priority(p.eft) || deny"),
        ];
        for (model, effect) in models {
            setup(model, &CONF.replace("{effect}", effect), policy);
        }
        Spi::run(
            "create table shared_docs (key text primary key);
             insert into shared_docs select 'doc' || g from generate_series(1, 3000) g;
             insert into pgcasbin.rule_shared_priority__p (sub, obj, act, eft, priority)
               select 'staff', 'doc' || g, 'read', 'allow', '3' from generate_series(5000, 9000) g;
             analyze shared_docs, pgcasbin.rule_shared_priority__p;",
        )
        .unwrap();
        let checked = |model: &str, user: &str, act: &str, forced: &str| {
            texts(&format!(
                "select d.key from (select key from shared_docs union all select null) d \
                 where pgcasbin.enforce(array[{user}, d.key, {act}], '{model}'{forced}) order by 1"
            ))
        };
        for (model, _) in models {
            for user in ["'alice'", "'bob'", "'nobody'", "null"] {
                for act in ["'read'", "'view'", "'write'", "''"] {
                    assert_eq!(
                        checked(model, user, act, ""),
                        checked(model, user, act, " || ''"),
                        "{model} {user} {act}"
                    );
                }
            }
        }
        assert_eq!(checked("shared_deny", "'alice'", "'read'", "").len(), 2333);
        let plan = texts(
            "explain (costs off) select key from shared_docs d where key = 'doc7000' \
             and pgcasbin.enforce(array['alice', d.key, 'read'], 'shared_priority')",
        )
        .join("\n");
        assert!(
            !plan.contains("Scan on enforce1_p_rules")
                && !plan.contains("enforce1_p_allowed")
                && plan.matches("CTE enforce1_act_set").count() == 1
                && plan.contains("Index Cond: ((sub = g_closure.role) AND (obj = 'doc7000'::text)"),
            "{plan}"
        );
        // Two checks of one key read the names that both ask for once.
        let both = |forced: &str| {
            format!(
                "select d.key from shared_docs d \
                 where pgcasbin.enforce(array['alice', d.key, 'read'], 'shared_deny'{forced}) \
                   and pgcasbin.enforce(array['bob', d.key, 'read'], 'shared_deny'{forced}) \
                 order by 1"
            )
        };
        assert_eq!(texts(&both("")), texts(&both(" || ''")));
        let plan = texts(&format!("explain (costs off) {both}", both = both(""))).join("\n");
        assert!(
            plan.matches("CTE enforce1_act_set").count() == 1
                && plan.contains("CTE Scan on enforce1_p_allowed keys")
                && !plan.contains("enforce2_p_allowed")
                && !plan.contains("enforce2_act_set"),
            "{plan}"
        );
    }

    /// Under deny-override, a key that the rules bind is allowed unless they deny it: the rows
    /// are filtered by the keys denied, with NULL fields, no rules, and wherever the call is.
    #[pg_test]
    fn enforce_filters_rows_by_the_keys_denied() {
        const CONF: &str = "
[request_definition]
r = sub, dom, obj, act
[policy_definition]
p = sub, dom, obj, act, eft
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && r.dom == p.dom && g2(r.obj, p.obj) && r.act == p.act
";
        let policy = "p, alice, d1, doc1, read, deny\np, staff, d1, group, read, deny\n\
             p, alice, d2, doc3, read, allow\np, bob, d2, doc1, write, deny\n\
             p, staff, d1, 7, read, deny\np, staff, d1, 007, read, deny\n\
             p, staff, d1, x, read, deny\np, alice, , , read, deny\n\
             g, alice, staff\ng2, doc2, group\ng2, 12, group";
        setup("denied", CONF, policy);
        setup("denied_none", CONF, "");
        Spi::run(
            "create table denied_docs (id int primary key, dom text, obj text);
             insert into denied_docs (id, dom, obj) values (1, 'd1', 'doc1'), (2, 'd1', 'doc2'),
               (3, 'd1', 'doc3'), (4, 'd2', 'doc1'), (5, null, 'doc1'), (6, 'd1', null),
               (7, null, null), (8, '', ''), (12, 'd1', 'doc9');
             create table denied_users (name text);
             insert into denied_users values ('alice'), ('bob'), (null);
             create table denied_many (id int primary key, obj text);
             insert into denied_many select g, 'doc' || g % 50 from generate_series(1, 3000) g;
             analyze denied_docs, denied_many;",
        )
        .unwrap();
        let call = |model: &str, forced: bool, user: &str, obj: &str, act: &str| {
            format!(
                "pgcasbin.enforce(array[{user}, d.dom, {obj}, {act}], '{model}'{forced})",
                forced = if forced { " || ''" } else { "" }
            )
        };
        let queries = |forced: bool, model: &str, user: &str| {
            let call = |user, obj, act| call(model, forced, user, obj, act);
            let read = call(user, "d.obj", "'read'");
            let by_id = call(user, "d.id::text", "'read'");
            let write = call("'bob'", "d.obj", "'write'");
            [
                format!("select d.id::text from denied_docs d where {read} order by d.id"),
                format!(
                    "select concat_ws(':', d.id, coalesce(({read})::text, 'NULL'), \
                       coalesce((not {read})::text, 'NULL'), ({read} or {write})::text) \
                     from denied_docs d order by d.id"
                ),
                format!("select d.id::text from denied_docs d where not {read} order by d.id"),
                format!(
                    "select d.id::text from denied_docs d where {read} and {write} order by d.id"
                ),
                format!(
                    "select d.id::text from denied_docs d where {read} or {write} order by d.id"
                ),
                format!("select d.id::text from denied_docs d where {by_id} order by d.id"),
                format!(
                    "select concat_ws(':', o.id, d.id) from denied_docs o \
                     left join denied_docs d on d.id = o.id and {read} order by o.id"
                ),
                format!(
                    "select d.id::text from denied_docs d where {read} \
                     order by d.id desc limit 3"
                ),
                format!(
                    "select concat_ws(':', u.name, (select count(*) from denied_docs d where {by_user})) \
                     from denied_users u order by 1",
                    by_user = call("u.name", "d.obj", "'read'")
                ),
                format!(
                    "select d.id::text from denied_docs d where exists \
                       (select from denied_users u where {by_user}) order by d.id",
                    by_user = call("u.name", "d.obj", "'read'")
                ),
            ]
        };
        for model in ["denied", "denied_none"] {
            for user in [
                "'alice'",
                "'bob'",
                "'nobody'",
                "''",
                "null",
                "(select 'alice')",
            ] {
                for (inlined, forced) in queries(false, model, user)
                    .iter()
                    .zip(queries(true, model, user))
                {
                    assert_eq!(texts(inlined), texts(&forced), "{inlined}");
                }
            }
        }
        let alice = queries(false, "denied", "'alice'");
        assert_eq!(texts(&alice[0]), ["3", "4", "12"]);
        assert_eq!(texts(&alice[5]), ["1", "2", "3", "4", "6", "8"]);
        assert_eq!(
            texts(&queries(false, "denied_none", "'alice'")[0]),
            ["1", "2", "3", "4", "8", "12"]
        );
        // A generic plan decides as the function does for each subject.
        Spi::run(
            "set local plan_cache_mode = force_generic_plan;
             prepare denied_to(text) as select d.id from denied_docs d
               where pgcasbin.enforce(array[$1, d.dom, d.obj, 'read'], 'denied');
             create temp table denied_generic as execute denied_to('alice');
             insert into denied_generic select -1;
             create temp table denied_to_bob as execute denied_to('bob');
             insert into denied_generic select id from denied_to_bob;",
        )
        .unwrap();
        assert_eq!(
            texts("select string_agg(id::text, ',' order by ctid) from denied_generic"),
            ["3,4,12,-1,1,2,3,4,8,12"]
        );
        let plan = |tail: &str| {
            texts(&format!(
                "explain (costs off) select d.id from denied_many d where \
                 pgcasbin.enforce(array['alice', 'd1', d.obj, 'read'], 'denied') {tail}"
            ))
        };
        let all = plan("").join("\n");
        assert!(
            all.matches("Scan on denied_many").count() == 1
                && all.contains(
                    "Filter: COALESCE(((obj IS NOT NULL) AND (NOT (ANY (obj = (hashed SubPlan 1).col1)))), false)"
                ),
            "{all}"
        );
        let top_k = plan("order by d.id limit 5");
        assert!(
            top_k[0] == "Limit"
                && top_k[1].contains("Index Scan using denied_many_pkey")
                && top_k[2].contains("NOT (ANY (obj = (hashed SubPlan 1).col1))"),
            "{top_k:#?}"
        );
    }

    /// A top-k returns the rows the function allows, and filters the rows an index orders by
    /// the allowed keys of a key domain instead of joining them. Its matcher compares the key
    /// with a rule field by an inequality, so the rules alone do not tell the keys they match.
    #[pg_test]
    fn enforce_among_keys_filters_a_top_k() {
        const CONF: &str = "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act, eft, priority
[role_definition]
g = _, _
[policy_effect]
e = {effect}
[matchers]
m = g(r.sub, p.sub) && keyMatch(r.obj, p.obj) && r.act == p.act && r.obj != p.act
";
        let policy = "p, alice, doc*, read, allow, 5\np, alice, doc3*, read, deny, 1\n\
             p, alice, doc2*, write, allow, 5\np, bob, doc17*, read, allow, 5\n\
             p, bob, doc170, write, allow, 5\np, all, *, read, allow, 5\n\
             p, all, *, write, allow, 5";
        for (model, effect) in [
            ("top_allow", "some(where (p.eft == allow))"),
            ("top_priority", "priority(p.eft) || deny"),
        ] {
            setup(model, &CONF.replace("{effect}", effect), policy);
        }
        Spi::run(
            "create table top_docs (id int primary key, key text);
             insert into top_docs
               select g, case when g % 10 <> 9 then 'doc' || g end from generate_series(1, 3000) g;
             analyze top_docs;",
        )
        .unwrap();
        let call = |model: &str, forced: bool, user: &str, act: &str| {
            format!(
                "pgcasbin.enforce(array['{user}', d.key, '{act}'], '{model}'{forced})",
                forced = if forced { " || ''" } else { "" }
            )
        };
        let conditions = |forced: bool, user: &str| {
            let call = |model, act| call(model, forced, user, act);
            [
                call("top_allow", "read"),
                format!(
                    "{priority} and d.id % 2 = 0",
                    priority = call("top_priority", "read")
                ),
                format!(
                    "{priority} and {allow}",
                    priority = call("top_priority", "read"),
                    allow = call("top_allow", "write")
                ),
                format!(
                    "{priority} or {allow}",
                    priority = call("top_priority", "read"),
                    allow = call("top_allow", "write")
                ),
            ]
        };
        let tails = [
            "order by d.id limit 7",
            "order by d.id desc limit 5 offset 3",
            "order by d.key desc nulls last, d.id fetch first 4 rows with ties",
        ];
        for user in ["alice", "bob", "all", "nobody"] {
            for (inlined, forced) in conditions(false, user).iter().zip(conditions(true, user)) {
                for tail in tails {
                    let top_k = |condition: &str| {
                        texts(&format!(
                            "select d.id::text from top_docs d where {condition} {tail}"
                        ))
                    };
                    assert_eq!(top_k(inlined), top_k(&forced), "{inlined} {tail}");
                }
            }
        }
        // A subject that is not a column is tested for NULL within the filter.
        let of_setting = |forced: &str, tail: &str| {
            format!(
                "select d.id::text from top_docs d where pgcasbin.enforce(\
                 array[current_setting('top.user', true), d.key, 'read'], 'top_priority'{forced}) \
                 and pgcasbin.enforce(\
                 array[current_setting('top.user', true), d.key, 'write'], 'top_allow'{forced}) \
                 {tail}"
            )
        };
        for user in ["alice", "nobody", ""] {
            Spi::run(&format!(
                "select set_config('top.user', nullif('{user}', ''), false)"
            ))
            .unwrap();
            for tail in tails {
                assert_eq!(
                    texts(&of_setting("", tail)),
                    texts(&of_setting(" || ''", tail)),
                    "{user} {tail}"
                );
            }
        }
        let of_setting_plan = texts(&format!(
            "explain (costs off) {top_k}",
            top_k = of_setting("", tails[0])
        ))
        .join("\n");
        assert!(
            of_setting_plan.contains(
                "Filter: COALESCE(((current_setting('top.user'::text, true) IS NOT NULL) AND (ANY"
            ) && of_setting_plan.matches("IS NOT NULL").count() == 1,
            "{of_setting_plan}"
        );
        let alice = conditions(false, "alice");
        assert_eq!(
            texts(&format!(
                "select d.id::text from top_docs d where {condition} order by d.id limit 7",
                condition = alice[2]
            )),
            ["2", "20", "21", "22", "23", "24", "25"]
        );
        let plan = |condition: &str, tail: &str| {
            texts(&format!(
                "explain (costs off) select d.id from top_docs d where {condition} {tail}"
            ))
        };
        // The scan in the order of the index, under a test that some key is allowed, filters
        // by the allowed keys, which both read from one CTE.
        for (condition, allowed) in [
            (&alice[0], "enforce1_p_allowed"),
            (&alice[2], "enforce2_p_allowed"),
        ] {
            let plan = plan(condition, tails[0]);
            let scan = plan
                .iter()
                .position(|line| line.contains("->  Index Scan using top_docs_pkey"))
                .unwrap_or_else(|| panic!("{plan:#?}"));
            assert!(
                plan[0] == "Limit"
                    && plan[scan - 2].trim() == "->  Result"
                    && plan[scan - 1].contains("One-Time Filter: (InitPlan")
                    && plan[scan + 1].contains("Filter: COALESCE(")
                    && plan[scan + 1].contains("hashed SubPlan")
                    && plan
                        .iter()
                        .filter(|line| line.trim() == format!("CTE {allowed}"))
                        .count()
                        == 1
                    && plan
                        .iter()
                        .filter(|line| line.contains(&format!("CTE Scan on {allowed} ")))
                        .count()
                        == 1
                    && !plan.iter().any(|line| line.contains("Materialize")),
                "{plan:#?}"
            );
        }
        // A CTE of the query with the name of one of the check's, and a key domain that reads an
        // enclosing query: the check keeps its CTEs.
        let named_alike = |forced: &str| {
            format!(
                "with keys as (select 4 as most) select d.id::text from top_docs d, keys \
                 where pgcasbin.enforce(array['bob', d.key, 'read'], 'top_allow'{forced}) \
                 order by d.id limit (select most from keys)"
            )
        };
        let of_enclosing = |forced: &str| {
            format!(
                "select concat_ws(':', o.id, (select string_agg(t.id::text, ',') from ( \
                   select d.id from top_docs d where d.id % 100 = o.id \
                     and pgcasbin.enforce(array['bob', d.key, 'read'], 'top_allow'{forced}) \
                   order by d.id limit 3) t)) \
                 from top_docs o where o.id in (70, 71, 72) order by o.id"
            )
        };
        for query in [named_alike, of_enclosing] {
            assert_eq!(texts(&query("")), texts(&query(" || ''")));
            let plan = texts(&format!("explain (costs off) {query}", query = query(""))).join("\n");
            assert!(
                plan.contains("hashed SubPlan") && !plan.contains("enforce1_p_allowed"),
                "{plan}"
            );
        }
        // A top-k in a subquery, reading a CTE of the query around it.
        let in_subquery = |forced: &str| {
            format!(
                "with docs as (select * from top_docs where id > 100) \
                 select t.id::text from (select d.id from docs d \
                   where pgcasbin.enforce(array['bob', d.key, 'read'], 'top_allow'{forced}) \
                   order by d.id limit 3) t order by t.id"
            )
        };
        assert_eq!(texts(&in_subquery("")), texts(&in_subquery(" || ''")));
        assert_eq!(texts(&in_subquery("")), ["170", "171", "172"]);
        assert_eq!(texts(&named_alike("")), ["17", "170", "171", "172"]);
        assert_eq!(
            texts(&of_enclosing("")),
            ["70:170,1770", "71:171,1771", "72:172,1772"]
        );
        // Not a top-k: all the rows, or the first of the groups.
        for tail in ["", "group by d.id order by d.id limit 7"] {
            let plan = plan(&alice[0], tail).join("\n");
            assert!(
                plan.contains("Semi Join") && !plan.contains("hashed SubPlan"),
                "{plan}"
            );
        }
    }

    /// A top-k whose checks every match by the columns or a prefix that the rules name filters
    /// its rows by what the rules match, deciding no key before its scan, and returns the rows
    /// the function allows: by grants of documents, of a prefix, of a folder and of the
    /// project of a row, with rules that deny before and after those that allow.
    #[pg_test]
    fn enforce_filters_a_top_k_by_what_the_rules_match() {
        const CONF: &str = "
[request_definition]
r = sub, tenant, obj, act, parent
r2 = sub, tenant, obj, act, parent
[policy_definition]
p = sub, tenant, obj, act, eft, priority
p2 = sub, tenant, obj, act, eft, priority
[role_definition]
g = _, _, _
g2 = _, _, _
[policy_effect]
e = {effect}
e2 = {effect}
[matchers]
m = (p.tenant == r.tenant || p.tenant == \"*\") && g(r.sub, p.sub, r.tenant) && (r.act == p.act || p.act == \"*\") && (keyMatch(r.obj, p.obj) || g2(r.obj, p.obj, r.tenant) || (r.parent != \"\" && g2(r.parent, p.obj, r.tenant)))
m2 = (p2.tenant == r2.tenant || p2.tenant == \"*\") && (p2.sub == \"*\" || g(r2.sub, p2.sub, r2.tenant)) && (r2.act == p2.act || p2.act == \"*\") && (keyMatch(r2.obj, p2.obj) || g2(r2.obj, p2.obj, r2.tenant) || (r2.parent != \"\" && g2(r2.parent, p2.obj, r2.tenant)))
";
        let policy = "p, docs, t1, doc:d1:3, read, allow, 5\np, docs, t1, doc:d1:4, read, allow, 5\n\
             p, docs, t1, doc:d2:7, read, allow, 5\np, docs, t1, doc:d1:4, read, deny, 1\n\
             p, docs, t1, doc:d2:8, read, deny, 9\np, docs, t1, doc:d2:8, read, allow, 5\n\
             p, owner, *, doc:*, read, allow, 9\n\
             p, project, t1, project:d1, read, allow, 5\n\
             p, folder, t1, folder:f, read, allow, 5\np, folder, t1, doc:d1:21, read, deny, 1\n\
             p, mixed, t1, project:d2, read, allow, 5\np, mixed, t1, doc:d2:1*, read, deny, 3\n\
             p, mixed, t1, doc:d2:12, read, allow, 1\np, mixed, t2, doc:*, read, allow, 1\n\
             p2, *, *, *, *, allow, 99\np2, bounded, t1, project:d2, read, deny, 1\n\
             p2, fenced, t1, doc:d1:*, *, deny, 1\n\
             g, u_docs, docs, t1\ng, u_owner, owner, t1\ng, u_project, project, t1\n\
             g, u_folder, folder, t1\ng, u_mixed, docs, t1\ng, u_mixed, mixed, t1\n\
             g, u_bounded, owner, t1\ng, u_bounded, bounded, t1\n\
             g, u_fenced, project, t1\ng, u_fenced, fenced, t1\n\
             p, curbed, t1, folder:f, read, deny, 1\np, curbed, t1, doc:d1:5, read, deny, 1\n\
             p, barred, t1, project:d2, read, deny, 1\np, barred, t1, doc:d1:5, read, deny, 1\n\
             g, u_curbed, owner, t1\ng, u_curbed, curbed, t1\n\
             g, u_barred, owner, t1\ng, u_barred, barred, t1\n\
             g, u_curbed_docs, docs, t1\ng, u_curbed_docs, curbed, t1\n\
             g2, doc:d1:20, folder:f, t1\ng2, doc:d1:21, folder:f, t1\ng2, doc:d2:22, folder:f, t1";
        let effects = [
            ("rf_allow", "some(where (p.eft == allow))"),
            ("rf_priority", "priority(p.eft) || deny"),
            (
                "rf_not_deny",
                "some(where (p.eft == allow)) && !some(where (p.eft == deny))",
            ),
        ];
        for (model, effect) in effects {
            setup(model, &CONF.replace("{effect}", effect), policy);
        }
        Spi::run(
            "create table rf_chunks (id int primary key, dataset text, key text, rank int);
             insert into rf_chunks
               select g, d, case when g % 13 > 0 then 'doc:' || d || ':' || g / 3 % 30 end, g * 7 % 37
               from (select g, case when g % 3 = 0 then 'd2' when g % 31 > 0 then 'd1' end d
                     from generate_series(1, 300) g) g;
             create index rf_chunks_rank on rf_chunks (rank);
             analyze rf_chunks;",
        )
        .unwrap();
        let checks = |model: &str, forced: &str, user: &str, parent: &str| {
            let request = format!("array['{user}', 't1', c.key, 'read', {parent}]");
            format!(
                "pgcasbin.enforce({request}, '{model}'{forced}) \
                 and pgcasbin.enforce({request}, '{model}'{forced}, '2')"
            )
        };
        let scopes = [
            ("c.dataset = 'd1'", "'project:d1'"),
            (
                "c.dataset = any (array['d1', 'd2'])",
                "'project:' || c.dataset",
            ),
            ("true", "'project:' || c.dataset"),
            ("c.rank > 30", "''"),
        ];
        let tails = [
            "order by c.rank, c.id limit 7",
            "order by c.id desc limit 5 offset 2",
        ];
        let users = [
            "u_docs",
            "u_owner",
            "u_project",
            "u_folder",
            "u_mixed",
            "u_bounded",
            "u_fenced",
            "u_curbed",
            "u_barred",
            "u_curbed_docs",
            "nobody",
        ];
        let top_k = |model: &str, forced: &str, user: &str, scope: usize, tail: &str| {
            let (range, parent) = scopes[scope];
            format!(
                "select c.id::text from rf_chunks c where {range} and {checks} {tail}",
                checks = checks(model, forced, user, parent)
            )
        };
        for (model, _) in effects {
            for user in users {
                for scope in 0..scopes.len() {
                    for tail in tails {
                        let inlined = top_k(model, "", user, scope, tail);
                        assert_eq!(
                            texts(&inlined),
                            texts(&top_k(model, " || ''", user, scope, tail)),
                            "{inlined}"
                        );
                    }
                }
            }
        }
        let rows =
            |user: &str, scope: usize| texts(&top_k("rf_priority", "", user, scope, tails[0]));
        assert_eq!(
            rows("u_docs", 1),
            ["111", "201", "291", "11", "101", "191", "281"]
        );
        assert_eq!(rows("u_mixed", 1).len(), 7);
        assert_eq!(rows("u_fenced", 1), Vec::<String>::new());
        // The rows come in the order of the index, each probing the lists read from the rules,
        // under the tests that a rule allows and a row passes. No key is decided unless a rule
        // denies it.
        for model in ["rf_allow", "rf_priority"] {
            let plan = texts(&format!(
                "explain (analyze, costs off, timing off, summary off, buffers off) {top_k}",
                top_k = top_k(model, "", "u_project", 1, tails[0])
            ));
            let scan = plan
                .iter()
                .position(|line| line.contains("->  Index Scan using rf_chunks_rank"))
                .unwrap_or_else(|| panic!("{plan:#?}"));
            assert!(
                plan[scan - 1].contains("One-Time Filter: ((InitPlan")
                    && plan[scan + 1].contains("Filter: ")
                    && plan[scan + 1].contains("COALESCE(")
                    && plan[scan + 1].contains("hashed SubPlan")
                    && plan
                        .iter()
                        .any(|line| line.trim() == "CTE enforce1_p_allow_parent")
                    && plan
                        .iter()
                        .any(|line| line.trim() == "CTE enforce2_p2_allow_obj_prefix")
                    && plan
                        .iter()
                        .filter(|line| line.contains("Scan") && line.contains(" on rf_chunks c_"))
                        .all(|line| {
                            ["never executed", "rows=1 ", "rows=1.00 "]
                                .iter()
                                .any(|rows| line.contains(rows))
                        }),
                "{plan:#?}"
            );
        }
        // Not a top-k that a scan returns in order: the keys are decided among those of the rows.
        for tail in ["", "order by c.rank * 2 limit 7"] {
            let plan = texts(&format!(
                "explain (costs off) {query}",
                query = top_k("rf_priority", "", "u_project", 1, tail)
            ))
            .join("\n");
            assert!(!plan.contains("enforce1_p_allow_parent"), "{plan}");
        }
    }

    /// Whether a rule that denies comes before those that allow is told from their priorities:
    /// rules drawn at random, with ties, empty priorities and other spellings of one.
    #[pg_test]
    fn enforce_filters_a_top_k_by_the_rules_that_come_first() {
        const CONF: &str = "
[request_definition]
r = sub, obj, act, parent
[policy_definition]
p = sub, obj, act, eft{priority}
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = {effect}
[matchers]
m = g(r.sub, p.sub) && r.act == p.act && (keyMatch(r.obj, p.obj) || g2(r.obj, p.obj) || (r.parent != \"\" && g2(r.parent, p.obj)))
";
        let models = [
            ("first_priority", ", priority", "priority(p.eft) || deny"),
            ("first_id", "", "priority(p.eft) || deny"),
            (
                "first_not_deny",
                ", priority",
                "some(where (p.eft == allow)) && !some(where (p.eft == deny))",
            ),
        ];
        Spi::run(
            "select setseed(0.5);
             create table first_chunks as
               select g as id, 'd' || g % 2 as dataset, 'doc:' || g % 24 as key from generate_series(1, 48) g;
             create index on first_chunks (id);
             create table first_rules as
               select i, 'u' || i % 120 as sub,
                 (array['doc:' || (random() * 23)::int, 'doc:' || (random() * 23)::int, 'doc:1*',
                        'doc:2*', 'doc:*', 'project:d0', 'project:d1', 'folder:f'])
                   [1 + (random() * 7)::int] as obj,
                 (array['allow', 'allow', 'deny', 'deny', 'other'])[1 + (random() * 4)::int] as eft,
                 (array['1', '2', '02', '+2', '-1', '', '2147483647', '10'])
                   [1 + (random() * 7)::int] as priority
               from generate_series(1, 480) i;
             analyze first_chunks;",
        )
        .unwrap();
        for (model, priority, effect) in models {
            setup(
                model,
                &CONF
                    .replace("{priority}", priority)
                    .replace("{effect}", effect),
                "g2, doc:3, folder:f\ng2, doc:14, folder:f",
            );
            let (column, value) = if priority.is_empty() {
                ("", "")
            } else {
                (", priority", ", priority")
            };
            Spi::run(&format!(
                "insert into pgcasbin.rule_{model}__p (sub, obj, act, eft{column})
                   select sub, obj, 'read', eft{value} from first_rules order by i
                   on conflict do nothing"
            ))
            .unwrap();
            let allowed = |forced: &str, user: usize| {
                texts(&format!(
                    "select c.id::text from first_chunks c where pgcasbin.enforce(
                       array['u{user}', c.key, 'read', 'project:' || c.dataset], '{model}'{forced})
                     order by c.id limit 40"
                ))
            };
            for user in 0..120 {
                assert_eq!(
                    allowed("", user),
                    allowed(" || ''", user),
                    "{model}: {rules:?}",
                    rules = texts(&format!(
                        "select concat_ws(', ', i, obj, eft, priority) from first_rules
                         where sub = 'u{user}' order by i"
                    ))
                );
            }
        }
        // A priority that is no integer is not known to come after a rule that denies.
        Spi::run(
            "insert into pgcasbin.rule_first_priority__p (sub, obj, act, eft, priority)
             values ('odd', 'doc:none', 'read', 'allow', 'x'), ('odd', 'doc:*', 'read', 'allow', '2'),
                    ('odd', 'doc:1*', 'read', 'deny', '1')",
        )
        .unwrap();
        let odd = |forced: &str| {
            texts(&format!(
                "select c.id::text from first_chunks c where pgcasbin.enforce(
                   array['odd', c.key, 'read', ''], 'first_priority'{forced}) order by c.id limit 40"
            ))
        };
        assert_eq!(odd(""), odd(" || ''"));
    }

    /// For a subject allowed keys that no rule names, a top-k reads only the keys that the rules
    /// that deny name, by an index with the key column, and each key of its rows once if one
    /// denies by a prefix.
    #[pg_test]
    fn enforce_filters_a_top_k_by_the_keys_denied() {
        const CONF: &str = "
[request_definition]
r = sub, obj, act, parent
[policy_definition]
p = sub, obj, act, eft, priority
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = {effect}
[matchers]
m = g(r.sub, p.sub) && r.act == p.act && (keyMatch(r.obj, p.obj) || g2(r.obj, p.obj) || (r.parent != \"\" && g2(r.parent, p.obj)))
";
        let policy = "p, owner, doc:*, read, allow, 9\np, project, project:d1, read, allow, 5\n\
             p, named, doc:7, read, deny, 1\np, named, doc:11, read, deny, 1\n\
             p, named, folder:f, read, deny, 1\np, prefix, doc:7*, read, deny, 1\n\
             g, u_owner_named, owner\ng, u_owner_named, named\n\
             g, u_project_named, project\ng, u_project_named, named\n\
             g, u_owner_prefix, owner\ng, u_owner_prefix, prefix\n\
             p, late, doc:none, read, allow, 0\n\
             g, u_owner_named_late, owner\ng, u_owner_named_late, named\ng, u_owner_named_late, late\n\
             g, u_project_named_late, project\ng, u_project_named_late, named\n\
             g, u_project_named_late, late\n\
             g, u_owner_prefix_late, owner\ng, u_owner_prefix_late, prefix\n\
             g, u_owner_prefix_late, late\n\
             g2, doc:14, folder:f";
        let effects = [
            ("denied_priority", "priority(p.eft) || deny"),
            (
                "denied_not_deny",
                "some(where (p.eft == allow)) && !some(where (p.eft == deny))",
            ),
        ];
        for (model, effect) in effects {
            setup(model, &CONF.replace("{effect}", effect), policy);
        }
        Spi::run(
            "create table denied_chunks (id int primary key, dataset text, key text, rank int);
             insert into denied_chunks
               select g, 'd' || 1 + g % 2, 'doc:' || g % 2000, g * 7 % 20011
               from generate_series(1, 20000) g;
             create index denied_chunks_rank on denied_chunks (rank);
             create index denied_chunks_key on denied_chunks (dataset, key);
             analyze denied_chunks;",
        )
        .unwrap();
        let scopes = [
            ("array['d1']", "'project:d1'", 55),
            ("array['d1', 'd2']", "'project:' || c.dataset", 111),
        ];
        let top_k = |model: &str, forced: &str, user: &str, datasets: &str, parent: &str| {
            format!(
                "select c.id::text from denied_chunks c where c.dataset = any ({datasets}) \
                 and pgcasbin.enforce(array['{user}', c.key, 'read', {parent}], '{model}'{forced}) \
                 order by c.rank limit 200"
            )
        };
        for (model, _) in effects {
            // The keys read to decide them: none where the rules that deny come first.
            for (user, late, by_name) in [
                ("u_owner_named", false, true),
                ("u_project_named", false, true),
                ("u_owner_prefix", false, false),
                ("u_owner_named_late", true, true),
                ("u_project_named_late", true, true),
                ("u_owner_prefix_late", true, false),
            ] {
                for (datasets, parent, keys) in scopes {
                    let inlined = top_k(model, "", user, datasets, parent);
                    let allowed = texts(&inlined);
                    assert_eq!(allowed.len(), 200, "{inlined}");
                    assert_eq!(
                        allowed,
                        texts(&top_k(model, " || ''", user, datasets, parent)),
                        "{inlined}"
                    );
                    let plan = texts(&format!(
                        "explain (analyze, costs off, timing off, summary off, buffers off) {inlined}"
                    ));
                    let keys_read = plan
                        .iter()
                        .skip_while(|line| line.trim() != "CTE enforce1_p_deny_matched")
                        .nth(1)
                        .and_then(|line| line.split_once("rows=")?.1.split([' ', '.']).next())
                        .and_then(|rows| rows.parse::<usize>().ok())
                        .unwrap_or(0);
                    let reads_range = plan
                        .iter()
                        .any(|line| line.contains("rows=10000") || line.contains("rows=20000"));
                    assert!(
                        match (late && model == "denied_priority", by_name) {
                            (false, _) => keys_read == 0 && !reads_range,
                            (true, true) => (1..=3).contains(&keys_read) && !reads_range,
                            (true, false) => keys_read == keys,
                        },
                        "{keys_read} keys: {plan:#?}"
                    );
                }
            }
        }
    }

    /// A top-k whose rows a check filters by what its rules match fetches the rows of the keys
    /// instead where the rules of the subject name few, themselves or through a role, and match
    /// no other, and none passes among the first rows in its order, by an index with the key
    /// column: a key that is the column, or a prefix and a cast of it. It returns the rows the
    /// function allows either way, with a second check that denies one of the keys too.
    #[pg_test]
    fn enforce_fetches_the_rows_of_few_keys() {
        const CONF: &str = "
[request_definition]
r = sub, obj, act, parent
[policy_definition]
p = sub, obj, act, eft, priority
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = {effect}
[matchers]
m = g(r.sub, p.sub) && r.act == p.act && (keyMatch(r.obj, p.obj) || g2(r.obj, p.obj) || g2(r.parent, p.obj))
";
        let many = (1..=150)
            .map(|doc| format!("p, many, doc:{doc}, read, allow, 5\n"))
            .join("");
        let policy = format!(
            "p, few, doc:3, read, allow, 5\np, few, doc:40, read, allow, 5\n\
             p, few, doc:07, read, allow, 5\n\
             p, fenced, doc:40, read, deny, 1\n\
             p, owner, doc:*, read, allow, 9\np, late, doc:1999*, read, allow, 9\np, project, project:d1, read, allow, 5\n\
             p, folder, folder:f, read, allow, 5\n{many}\
             g, u_few, few\ng, u_fenced, few\ng, u_fenced, fenced\ng, u_owner, owner\ng, u_late, late\n\
             g, u_few_and_project, few\ng, u_few_and_project, project\n\
             g, u_folder, folder\ng, u_many, many\n\
             g2, doc:5, folder:f\ng2, doc:6, folder:f"
        );
        let effects = [
            ("few_allow", "some(where (p.eft == allow))"),
            ("few_priority", "priority(p.eft) || deny"),
        ];
        for (model, effect) in effects {
            setup(model, &CONF.replace("{effect}", effect), &policy);
        }
        let boundary_policy = format!(
            "p, everyone, doc:*, read, allow, 9\np, everyone, doc:40, read, deny, 1\n{members}",
            members = ["u_few", "u_fenced", "u_owner", "u_late", "u_many"]
                .map(|user| format!("g, {user}, everyone"))
                .join("\n")
        );
        setup(
            "few_boundary",
            &CONF.replace("{effect}", "priority(p.eft) || deny"),
            &boundary_policy,
        );
        Spi::run(
            "create table few_chunks (id int primary key, dataset text, source int, doc int, key text, rank int);
             insert into few_chunks
               select g, case when g % 3 = 0 then 'd2' else 'd1' end, g % 4, nullif(g % 2000, 13),
                 'doc:' || nullif(g % 2000, 13), g * 7 % 10007
               from generate_series(1, 20000) g;
             create index few_chunks_rank on few_chunks (rank);
             create index few_chunks_doc on few_chunks (dataset, doc);
             create index few_chunks_key on few_chunks (dataset, source, key);
             analyze few_chunks;",
        )
        .unwrap();
        let keys = ["c.key", "'doc:' || c.doc::text"];
        let tails = [
            "order by c.rank, c.id limit 7",
            "order by c.rank desc, c.id limit 3 offset 2",
            "order by c.rank limit 1",
        ];
        // Some rows are of a dataset where the subject is allowed nothing.
        let top_k = |model: &str, forced: &str, user: &str, key: &str, tail: &str| {
            let enforce = |model: &str| {
                format!(
                    "pgcasbin.enforce(array['{user}', {key}, 'read', \
                     'project:' || c.dataset], '{model}'{forced})"
                )
            };
            format!(
                "select c.id::text from few_chunks c \
                 where c.dataset = any (array['d1', 'd2']) and c.id > 20 and {checks} {tail}",
                checks = model.split('+').map(enforce).join(" and ")
            )
        };
        let users = [
            "u_few",
            "u_fenced",
            "u_owner",
            "u_late",
            "u_few_and_project",
            "u_folder",
            "u_many",
            "nobody",
        ];
        let models = effects.map(|(model, _)| model);
        for model in models.into_iter().chain(["few_priority+few_boundary"]) {
            for user in users {
                for key in keys {
                    for tail in tails {
                        let inlined = top_k(model, "", user, key, tail);
                        assert_eq!(
                            texts(&inlined),
                            texts(&top_k(model, " || ''", user, key, tail)),
                            "{inlined}"
                        );
                    }
                }
            }
        }
        assert_eq!(
            texts(&top_k("few_allow", "", "u_few", keys[1], tails[0])).len(),
            7
        );
        // The first rows give the columns that a joined table and a subquery of the top-k read.
        let joined_top_k = |forced: &str, user: &str| {
            format!(
                "select c.id || ':' || d.name || ':' || \
                   (select count(*) from few_chunks other where other.doc = c.doc) \
                 from few_chunks c join (values ('d1', 'one'), ('d2', 'two')) d(dataset, name) \
                   on d.dataset = c.dataset \
                 where c.dataset = any (array['d1', 'd2']) and c.id > 20 \
                   and pgcasbin.enforce(array['{user}', c.key, 'read', \
                   'project:' || c.dataset], 'few_priority'{forced}) \
                 order by c.rank, d.name limit 7"
            )
        };
        for user in users {
            assert_eq!(
                texts(&joined_top_k("", user)),
                texts(&joined_top_k(" || ''", user)),
                "{user}"
            );
        }
        let joined_plan = texts(&format!(
            "explain (analyze, costs off, timing off, summary off, buffers off) {joined_top_k}",
            joined_top_k = joined_top_k("", "u_few")
        ))
        .join("\n");
        assert!(
            joined_plan.contains("Subquery Scan on first_rows (actual")
                && !joined_plan.contains("Subquery Scan on first_rows (actual rows=0"),
            "{joined_plan}"
        );
        let scans = |user: &str, key: &str| {
            texts(&format!(
                "explain (analyze, costs off, timing off, summary off, buffers off) {top_k}",
                top_k = top_k("few_priority", "", user, key, tails[0])
            ))
            .into_iter()
            .filter(|line| line.contains(" on few_chunks c"))
            .join("\n")
        };
        let by_key = "on few_chunks c (";
        let in_order = "Scan using few_chunks_rank on few_chunks c_1 (";
        for key in keys {
            // Few keys with none among the first rows: their rows are looked up.
            for user in ["u_few", "u_fenced", "u_folder"] {
                let scans = scans(user, key);
                assert!(
                    scans.contains(&format!("{by_key}actual"))
                        && scans.contains(&format!("{in_order}never executed")),
                    "{user} {key}: {scans}"
                );
            }
            // Keys of some first rows, whether few, by a prefix or of a project: the scan in
            // order stops there, and no row is read to test that some passes.
            for user in ["u_many", "u_owner", "u_few_and_project"] {
                let scans = scans(user, key);
                assert!(
                    scans.contains(&format!("{by_key}never executed"))
                        && scans.contains(&format!("{in_order}never executed"))
                        && scans.matches("(actual").count() == 1,
                    "{user} {key}: {scans}"
                );
            }
            // A prefix of keys with too few among the first rows: the rows are filtered in
            // their order.
            let scans_of_late = scans("u_late", key);
            assert!(
                scans_of_late.contains(&format!("{by_key}never executed"))
                    && scans_of_late.contains(&format!("{in_order}actual")),
                "u_late {key}: {scans_of_late}"
            );
        }
    }

    /// A key that is a cast or a constant prefix or suffix of an operand decides as the function
    /// does, by rules written as the key is and by others, and joins the allowed keys by the
    /// operand.
    #[pg_test]
    fn enforce_joins_allowed_keys_by_the_operand_of_a_key() {
        const CONF: &str = "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act, eft, priority
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = {effect}
[matchers]
m = g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act
";
        let models = [
            ("inv_allow", "some(where (p.eft == allow))"),
            (
                "inv_deny",
                "some(where (p.eft == allow)) && !some(where (p.eft == deny))",
            ),
            ("inv_priority", "priority(p.eft) || deny"),
        ];
        Spi::run(
            "create table inv_items (id int primary key, ref int, big bigint, uid uuid, name text);
             insert into inv_items select g, g, g * 10000000000, md5(g::text)::uuid, 'n' || g
               from generate_series(0, 119) g;
             update inv_items set ref = null, big = null, uid = null, name = null where id % 10 = 9;
             create table inv_many (id int primary key, name text unique);
             insert into inv_many select g, 'n' || g from generate_series(0, 19999) g;
             analyze inv_items, inv_many;",
        )
        .unwrap();
        for (model, effect) in models {
            setup(model, &CONF.replace("{effect}", effect), "");
            Spi::run(&format!(
                "insert into pgcasbin.rule_{model}__p (sub, obj, act, eft, priority)
                   select 'few', obj, 'read', 'allow', '5' from unnest(array[
                     '0', '1', '-0', '01', ' 2', '+3', '4 ', '5', 'abc', '', '99999999999',
                     '50000000000', md5('6')::uuid::text, upper(md5('7')::uuid::text), md5('8'),
                     '{{' || md5('16')::uuid || '}}', 'doc:10', 'doc:011', 'doc:', 'doc:x', 'oc:17',
                     '12:doc', '012:doc', ':doc', '18:do', 'xn14', 'n13', 'x', 'folder']) obj
                   union all
                   values ('few', '1', 'write', 'allow', '5'), ('few', '2', 'write', 'allow', '5'),
                     ('few', '5', 'read', 'deny', '1'), ('all', 'everything', 'read', 'allow', '5'),
                     ('all', 'folder', 'read', 'deny', '1');
                 insert into pgcasbin.rule_{model}__g2 (member, role)
                   values ('3', 'folder'), ('03', 'folder'), ('doc:3', 'folder'), ('xn3', 'folder')
                   union all
                   select distinct key, 'everything' from inv_items, lateral (values (id::text),
                     (big::text), (uid::text), ('doc:' || id), (id || ':doc'), ('x' || name)) k(key)
                   where key is not null;
                 analyze pgcasbin.rule_{model}__p, pgcasbin.rule_{model}__g2;"
            ))
            .unwrap();
        }
        let keys = [
            "i.id::text",
            "i.ref::text",
            "i.big::text",
            "i.uid::text",
            "'doc:' || i.ref::text",
            "i.ref::text || ':doc'",
            "'x' || i.name",
        ];
        let call = |model: &str, forced: bool, user: &str, key: &str, act: &str| {
            format!(
                "pgcasbin.enforce(array[{user}, {key}, '{act}'], '{model}'{forced})",
                forced = if forced { " || ''" } else { "" }
            )
        };
        let decisions = |check: &str| {
            texts(&format!(
                "select concat_ws(':', s.sub, i.id, coalesce(({check})::text, 'NULL'), \
                   exists (select from inv_items f where f.id = i.id and ({check}))) \
                 from inv_items i, (values ('few'), ('all'), ('none'), (null)) s(sub) order by 1"
            ))
        };
        for (model, _) in models {
            for user in ["'few'", "s.sub"] {
                for key in keys {
                    let checks = |forced: bool| {
                        let call = |act| call(model, forced, user, key, act);
                        [
                            call("read"),
                            format!("not {read}", read = call("read")),
                            format!(
                                "{read} or {write}",
                                read = call("read"),
                                write = call("write")
                            ),
                        ]
                    };
                    for (inlined, forced) in checks(false).iter().zip(checks(true)) {
                        assert_eq!(decisions(inlined), decisions(&forced), "{inlined}");
                    }
                }
            }
        }
        let allowed = |model: &str, user: &str, key: &str| {
            texts(&format!(
                "select i.id::text from inv_items i where {check} order by i.id",
                check = call(model, false, user, key, "read")
            ))
        };
        assert_eq!(
            keys.map(|key| allowed("inv_allow", "'few'", key)),
            [
                &["0", "1", "3", "5"][..],
                &["0", "1", "3", "5"],
                &["0", "5"],
                &["6"],
                &["3", "10"],
                &["12"],
                &["3", "14"]
            ]
        );
        assert_eq!(allowed("inv_deny", "'few'", keys[0]), ["0", "1", "3"]);
        assert_eq!(allowed("inv_priority", "'all'", keys[0]).len(), 119);
        assert_eq!(allowed("inv_allow", "'none'", keys[0]).len(), 0);
        let plan = |key: &str| {
            texts(&format!(
                "explain (costs off) select i.id from inv_many i where {check}",
                check = call("inv_allow", false, "'few'", key, "read")
            ))
            .join("\n")
        };
        for (key, index_condition) in [
            ("i.id::text", "Index Cond: (id = "),
            ("'doc:' || i.id::text", "Index Cond: (id = "),
            ("'x' || i.name", "Index Cond: (name = "),
        ] {
            let plan = plan(key);
            assert!(plan.contains(index_condition), "{plan}");
        }
        let plan = plan("i.id::varchar");
        assert!(!plan.contains("Index Cond: (id = "), "{plan}");
    }

    /// A call in the subquery of EXISTS or IN, with a key the enclosing query takes part in,
    /// decides as the function does: joined with the allowed keys where the subquery's rows may
    /// repeat, and not where it counts or limits them.
    #[pg_test]
    fn enforce_in_an_existence_test_joins_the_allowed_keys() {
        const CONF: &str = "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act, eft
[role_definition]
g = _, _
[policy_effect]
e = {effect}
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
";
        let policy = "p, alice, doc1, read, allow\np, editor, doc2, read, allow\n\
             p, editor, doc3, read, allow\np, alice, doc3, read, deny\n\
             p, bob, doc3, read, allow\np, bob, doc4, write, allow\n\
             p, alice, , read, allow\np, , doc5, read, allow\n\
             g, alice, editor\ng, carol, editor";
        let models = [
            ("in_allow", "some(where (p.eft == allow))"),
            (
                "in_deny",
                "some(where (p.eft == allow)) && !some(where (p.eft == deny))",
            ),
            ("in_no_deny", "!some(where (p.eft == deny))"),
        ];
        Spi::run(
            "create table in_docs (key text);
             insert into in_docs values ('doc1'), ('doc2'), ('doc3'), ('doc4'), ('doc5'), ('doc9'),
               (''), (null);
             create table in_subjects (sub text, team text);
             insert into in_subjects values ('alice', 'a'), ('alice', 'a'), ('bob', 'b'),
               ('carol', 'b'), ('nobody', 'a'), ('', 'a'), (null, 'b');",
        )
        .unwrap();
        let tests = |model: &str| {
            let call = |user: &str, act: &str| {
                format!("pgcasbin.enforce(array[{user}, d.key, {act}], {model})")
            };
            let read = call("s.sub", "'read'");
            [
                format!("exists (select from in_subjects s where {read})"),
                format!("not exists (select from in_subjects s where s.team = 'b' and {read})"),
                format!("d.key in (select d.key from in_subjects s where {read})"),
                format!("'a' not in (select s.team from in_subjects s where {read})"),
                format!(
                    "exists (select from in_subjects s, (values ('read'), ('write'), (null)) a(act) \
                     where {any_act} and s.team = 'b')",
                    any_act = call("s.sub", "a.act")
                ),
                format!(
                    "exists (select from (values ('read'), ('write')) a(act) where exists \
                     (select from in_subjects s where {any_act}))",
                    any_act = call("s.sub", "a.act")
                ),
                format!(
                    "exists (select from in_subjects s where {read} and {of_user})",
                    of_user = call("(select 'bob')", "'read'")
                ),
                format!("exists (select from in_subjects s where {read} or s.team = 'c')"),
                format!("exists (select from in_subjects s where {read} limit 1)"),
                format!("exists (select from in_subjects s where {read} offset 1)"),
                format!("exists (select from in_subjects s where {read} having count(*) = 2)"),
                format!("2 in (select count(*) from in_subjects s where {read})"),
                format!("2 in (select row_number() over () from in_subjects s where {read})"),
                format!("(select count(*) from in_subjects s where {read}) = 2"),
            ]
        };
        let decisions = |test: &str| {
            texts(&format!(
                "select concat_ws(':', coalesce(d.key, 'NULL'), coalesce(({test})::text, 'NULL')) \
                 from in_docs d order by 1"
            ))
        };
        for (model, effect) in models {
            setup(model, &CONF.replace("{effect}", effect), "");
            for loaded in [false, true] {
                if loaded {
                    load(model, policy);
                }
                for (inlined, forced) in tests(&format!("'{model}'"))
                    .iter()
                    .zip(tests(&format!("'{model}' || ''")))
                {
                    assert_eq!(decisions(inlined), decisions(&forced), "{inlined}");
                }
            }
        }
        assert_eq!(
            decisions(&tests("'in_deny'")[0]),
            [
                ":true",
                "NULL:false",
                "doc1:true",
                "doc2:true",
                "doc3:true",
                "doc4:false",
                "doc5:true",
                "doc9:false"
            ]
        );
        let plan = |test: &str| {
            texts(&format!(
                "explain (costs off) select d.key from in_docs d where {test}"
            ))
            .join("\n")
        };
        let joined = plan(&tests("'in_allow'")[0]);
        assert!(!joined.contains("SubPlan"), "{joined}");
        let counted = plan(&tests("'in_allow'")[10]);
        assert!(counted.contains("SubPlan"), "{counted}");
    }

    /// A domain no rule names matches none, also when a role call reads it: domains are decided
    /// as the function call decides them.
    #[pg_test]
    fn enforce_decides_domains() {
        const CONF: &str = "
[request_definition]
r = sub, dom, act
[policy_definition]
p = sub, dom, act, eft, priority
[role_definition]
g = _, _, _
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && r.act == p.act
";
        setup(
            "dbd",
            CONF,
            "p, admin, d1, read, allow, 5\np, admin, d2, read, allow, 5\n\
             p, alice, d2, read, deny, 1\np, admin, d3, read, allow, 5\n\
             g, alice, admin, d1\ng, alice, admin, d2\ng, bob, admin, d3",
        );
        Spi::run("create table dbd_domains as select g as id from generate_series(1, 10) g")
            .unwrap();
        let query = |user: &str, model: &str| {
            format!(
                "select id::text from dbd_domains d \
                 where pgcasbin.enforce(array['{user}', 'd' || d.id, 'read'], {model}) \
                 order by d.id"
            )
        };
        for (user, allowed) in [("alice", vec!["1"]), ("bob", vec!["3"]), ("erin", vec![])] {
            assert_eq!(texts(&query(user, "'dbd'")), allowed, "{user}");
            assert_eq!(texts(&query(user, "'dbd' || ''")), allowed, "{user}");
        }
    }

    /// Subjects from `unnest` in a subquery reading the enclosing query's object are decided as
    /// the function call decides them.
    #[pg_test]
    fn enforce_decides_subjects_of_a_subquery() {
        setup(
            "kset",
            RBAC_RESOURCES,
            "p, reader, f1, read\np, editor, f2, read\np, admin, all, read\n\
             g, alice, reader\ng, bob, editor\ng, root, admin",
        );
        Spi::run(
            "create table kset_docs as select g as id, g % 20 as folder from generate_series(1, 2000) g;
             alter table kset_docs add primary key (id);
             insert into pgcasbin.rule_kset__g2 (member, role)
               select id::text, 'f' || folder from kset_docs
               union all
               select 'f' || f, 'all' from generate_series(0, 19) f;
             analyze kset_docs;",
        )
        .unwrap();
        let query = |subjects: &str| {
            format!(
                "select d.id::text from kset_docs d where exists (select 1 from {subjects} \
                 where pgcasbin.enforce(array[s, d.id::text, 'read'], 'kset')) order by d.id"
            )
        };
        let want: Vec<String> = (1..=2000)
            .filter(|i| i % 20 == 1 || i % 20 == 2)
            .map(|i| i.to_string())
            .collect();
        let few = "unnest(array['alice', 'bob']) s";
        assert_eq!(texts(&query(few)), want);
        let all = "unnest(array['alice', 'root']) s";
        assert_eq!(texts(&query(all)).len(), 2000);
    }

    /// With the subject known only when the query runs (a generic plan's parameter, a lateral
    /// reference), results are as the function call gives them, also for hidden sort keys, DESC
    /// NULLS FIRST, LIMIT and OFFSET.
    #[pg_test]
    fn enforce_decides_when_the_query_runs() {
        setup(
            "late",
            RBAC_RESOURCES,
            "p, reader, f1, read\np, admin, all, read\ng, alice, reader\ng, root, admin",
        );
        Spi::run(
            "create table late_docs as
               select g as id, g % 20 as folder, nullif(g % 7, 0) as rank from generate_series(1, 2000) g;
             alter table late_docs add primary key (id);
             create index on late_docs (rank);
             insert into pgcasbin.rule_late__g2 (member, role)
               select id::text, 'f' || folder from late_docs
               union all
               select 'f' || f, 'all' from generate_series(0, 19) f;
             analyze late_docs;
             create table late_users (name text primary key);
             insert into late_users values ('alice'), ('root'), ('nobody');
             set local plan_cache_mode = force_generic_plan;",
        )
        .unwrap();
        let tail = "order by d.rank desc nulls first, d.id limit 5 offset 2";
        Spi::run(&format!(
            "prepare late(text) as select d.id::text from late_docs d \
             where pgcasbin.enforce(array[$1, d.id::text, 'read'], 'late') {tail}"
        ))
        .unwrap();
        let called = |user: &str| {
            texts(&format!(
                "select d.id::text from late_docs d \
                 where pgcasbin.enforce(array['{user}', d.id::text, 'read'], 'late' || '') {tail}"
            ))
        };
        for user in ["alice", "root", "nobody"] {
            assert_eq!(
                texts(&format!("execute late('{user}')")),
                called(user),
                "{user}"
            );
        }
        let lateral = |model: &str| {
            texts(&format!(
                "select u.name || ':' || t.id from late_users u, lateral (
                   select d.id from late_docs d
                   where pgcasbin.enforce(array[u.name, d.id::text, 'read'], {model}) {tail}
                 ) t order by 1"
            ))
        };
        assert_eq!(lateral("'late'"), lateral("'late' || ''"));
        let count = "select count(*)::text from late_docs d \
                     where pgcasbin.enforce(array[(select 'alice'), d.id::text, 'read'], 'late')";
        assert_eq!(texts(count), ["100"]);
    }

    /// ipMatch rejects the empty rule's '' network, yet with rules that rule is never read, also
    /// when the planner sees the other request fields as constants.
    #[pg_test]
    fn builtins_skip_the_empty_rule_while_planning() {
        setup(
            "ipm",
            "
[request_definition]
r = sub, obj, ip
[policy_definition]
p = sub, obj, ip
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj && ipMatch(r.ip, p.ip)
",
            "p, alice, doc, 192.168.0.0/16",
        );
        Spi::run("create table ipm_docs (o text); insert into ipm_docs values ('doc'), ('x')")
            .unwrap();
        assert_eq!(
            texts(
                "select o || ':' || pgcasbin.enforce(array['alice', d.o, '192.168.1.5'], 'ipm') \
                 from ipm_docs d order by o"
            ),
            ["doc:true", "x:false"]
        );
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
    fn recreated_enforce_is_still_inlined() {
        setup("ext", ACL, "p, alice, data, read");
        let plan = || {
            texts(
                "explain (costs off) select pgcasbin.enforce(array['alice', obj, 'read'], 'ext') \
                 from (values ('data')) v(obj)",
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
             select pg_catalog.booleq(pgcasbin.enforce(array['alice', obj, 'read'], 'nested'), true) \
             from (values ('data')) v(obj)",
        )
        .join("\n");
        assert!(plan.contains("rule_nested__p"), "{plan}");
    }

    #[pg_test]
    fn enforce_reading_no_column_runs_once_as_the_function() {
        setup("once", ACL, "p, alice, data, read");
        let query = "select id, pgcasbin.enforce(array['alice', 'data', 'read'], 'once' || '') \
                     from generate_series(1, 3) id";
        let plan = texts(&format!("explain (costs off, verbose) {query}")).join("\n");
        assert!(
            plan.contains("InitPlan") && !plan.contains("rule_once__p"),
            "{plan}"
        );
        assert_eq!(
            texts(&format!("select e::text from ({query}) q(id, e)")),
            ["true"; 3]
        );
    }
}
