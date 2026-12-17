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
                && plan.contains("Semi Join")
                && plan.contains("Anti Join"),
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

    /// With the subject known and few objects allowed, the inlined check lists them, so the plan
    /// starts from them (here by the integer key the object field casts to text); with many, or
    /// with pgcasbin.candidate_limit = 0, it does not.
    /// Denied objects stay out either way.
    #[pg_test]
    fn enforce_lists_few_allowed_objects() {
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
             analyze few_docs;
             set local pgcasbin.candidate_limit = 1000;",
        )
        .unwrap();
        let query = |user: &str| {
            format!(
                "select id::text from few_docs d \
                 where pgcasbin.enforce(array['{user}', 'd1', d.id::text, 'read'], 'few') order by d.id"
            )
        };
        let plan = |user: &str| {
            texts(&format!("explain (costs off) {query}", query = query(user))).join("\n")
        };
        let listed = "Index Cond: (id = ANY";
        assert!(plan("alice").contains(listed), "{}", plan("alice"));
        assert!(!plan("root").contains(listed), "{}", plan("root"));
        let alice: Vec<String> = (1..=2000)
            .filter(|i| i % 20 == 1 && *i != 41)
            .map(|i| i.to_string())
            .collect();
        assert_eq!(texts(&query("alice")), alice);
        assert_eq!(texts(&query("root")).len(), 2000);
        Spi::run("set local pgcasbin.candidate_limit = 0").unwrap();
        assert!(!plan("alice").contains(listed), "{}", plan("alice"));
        assert_eq!(texts(&query("alice")), alice);
    }

    /// With a priority effect, documents no rule names are decided alike, so rows are decided by
    /// the exceptions among the named ones, listed once: as the function call decides them,
    /// whether the default is to allow or to deny, and by the rules per row when a pattern tells
    /// unnamed documents apart or more are named than `pgcasbin.candidate_limit`.
    #[pg_test]
    fn enforce_decides_rows_by_the_default_decision() {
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
        let exceptions = |user: &str| {
            Spi::get_one::<pgrx::JsonB>(&format!(
                "select pgcasbin._exceptions('byd', '{{\"\",r,p,e,m}}', 1, \
                 array['{user}', null, 'read'], 'doc:', 1000)"
            ))
            .unwrap()
            .map(|exceptions| exceptions.0.to_string())
        };
        let default_decision = |user: &str| {
            Spi::get_one::<bool>(&format!(
                "select pgcasbin._default_decision('byd', '{{\"\",r,p,e,m}}', 1, \
                 array['{user}', null, 'read'], 'doc:')"
            ))
            .unwrap()
        };
        let plan = texts(&format!(
            "explain (verbose, costs off) {q}",
            q = query("bob", "'byd'")
        ))
        .join("\n");
        assert!(plan.contains("_exceptions"), "{plan}");
        agree();
        assert_eq!(texts(&query("alice", "'byd'")).len(), 11);
        assert_eq!(texts(&query("bob", "'byd'")).len(), 28);
        // alice is denied but for folder 1's documents and 7, bob allowed but for folder 2's, 8 and 11.
        let allowed = exceptions("alice").unwrap();
        assert!(
            allowed.contains("doc:7") && !allowed.contains("doc:8"),
            "{allowed}"
        );
        assert_eq!(default_decision("alice"), Some(false));
        let denied = exceptions("bob").unwrap();
        assert!(
            denied.contains("doc:11") && denied.contains("doc:2\""),
            "{denied}"
        );
        assert_eq!(default_decision("bob"), Some(true));
        // carol's pattern goes on after the prefix; nothing is named for erin.
        assert_eq!(exceptions("carol"), None);
        assert_eq!(exceptions("erin").as_deref(), Some("{}"));
        assert_eq!(default_decision("erin"), Some(false));
        Spi::run("set local pgcasbin.candidate_limit = 5").unwrap();
        agree();
        Spi::run("set local pgcasbin.candidate_limit = 0").unwrap();
        let plan = texts(&format!(
            "explain (verbose, costs off) {q}",
            q = query("bob", "'byd'")
        ))
        .join("\n");
        assert!(!plan.contains("_exceptions"), "{plan}");
        agree();
    }

    /// Post-filtered, a query checks the rows of the rest of it, whose scans keep the query's
    /// quals alone: the rows the function call returns, in their order, whatever the query
    /// sorts, limits, joins and selects, and whether keys are NULL.
    #[pg_test]
    fn enforce_post_filters_as_the_function_decides() {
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
                    let post_filtered = crate::enforce::post_filtered_sql(query);
                    assert!(post_filtered.contains("WITH rows("), "{post_filtered}");
                    assert_eq!(texts(&post_filtered), texts(&called), "{user}: {query}");
                    assert_eq!(texts(query), texts(&called), "{user}: {query}");
                }
            }
        };
        agree();
        // Without candidates, a query that is no top-k has the one alternative.
        Spi::run("set local pgcasbin.candidate_limit = 0").unwrap();
        agree();
        Spi::run("reset pgcasbin.candidate_limit").unwrap();
        assert_eq!(texts(&queries("bob", "'pf'")[0]).len(), 26);
        // A select list that is volatile is evaluated for the rows the checks allow alone.
        let volatile = "select d.id || ':' || random() from pf_docs d \
             where pgcasbin.enforce(array['bob', 'doc:' || d.key, 'read'], 'pf')";
        let rewritten = crate::enforce::post_filtered_sql(volatile);
        assert!(!rewritten.contains("WITH rows("), "{rewritten}");
    }

    /// Decided by joins for the distinct keys of all its rows, a query returns the rows the
    /// function call allows: through every arm of the matcher, by priority, for NULL keys and
    /// without rules, whether the keys are many or few.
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
            ]
        };
        let agree = |model: &str| {
            let (inlined, called) = (format!("'{model}'"), format!("'{model}' || ''"));
            for user in USERS {
                for (query, called) in queries(user, &inlined).iter().zip(queries(user, &called)) {
                    assert_eq!(texts(query), texts(&called), "{user}: {query}");
                }
                let top_k = &queries(user, &inlined)[6];
                let post_filtered = crate::enforce::post_filtered_sql(top_k);
                assert_eq!(texts(&post_filtered), texts(top_k), "{user}");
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
        let agree_for_many_and_few_keys = || {
            for limit in ["0", "2", "1000"] {
                Spi::run(&format!("set local pgcasbin.candidate_limit = {limit}")).unwrap();
                agree("arms");
                agree("equal");
            }
            Spi::run("reset pgcasbin.candidate_limit").unwrap();
        };
        // Without rules the matcher sees an empty rule, which allows root alone.
        agree_for_many_and_few_keys();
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
        agree_for_many_and_few_keys();
        assert_eq!(texts(&queries("bob", "'arms'")[0]), ["39"]);
        assert_eq!(texts(&queries("bob", "'equal'")[0]), ["1"]);
        Spi::run("set local pgcasbin.candidate_limit = 0").unwrap();
        for model in ["'arms'", "'equal'"] {
            for query in &queries("bob", model)[..3] {
                let plan = texts(&format!("explain (costs off) {query}")).join("\n");
                assert!(plan.contains("CTE keys"), "{plan}");
            }
        }
    }

    /// A domain no rule names matches none, also when a role call reads it, so domains are
    /// decided by their default decision as the function call decides them.
    #[pg_test]
    fn enforce_decides_domains_by_the_default_decision() {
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
        let plan = texts(&format!(
            "explain (verbose, costs off) {q}",
            q = query("alice", "'dbd'")
        ))
        .join("\n");
        assert!(plan.contains("_exceptions"), "{plan}");
        for (user, allowed) in [("alice", vec!["1"]), ("bob", vec!["3"]), ("erin", vec![])] {
            assert_eq!(texts(&query(user, "'dbd'")), allowed, "{user}");
            assert_eq!(texts(&query(user, "'dbd' || ''")), allowed, "{user}");
        }
    }

    /// Subjects from `unnest` over literals are a known set: the objects any of them may read are
    /// listed, and the plan looks them up by key. A set allowing too many is not listed.
    #[pg_test]
    fn enforce_lists_objects_of_a_known_subject_set() {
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
        let plan = |subjects: &str| {
            texts(&format!(
                "explain (costs off) {query}",
                query = query(subjects)
            ))
            .join("\n")
        };
        let listed = "Index Cond: (id = ANY";
        let want: Vec<String> = (1..=2000)
            .filter(|i| i % 20 == 1 || i % 20 == 2)
            .map(|i| i.to_string())
            .collect();
        let few = "unnest(array['alice', 'bob']) s";
        assert!(plan(few).contains(listed), "{}", plan(few));
        assert_eq!(texts(&query(few)), want);
        let all = "unnest(array['alice', 'root']) s";
        assert!(!plan(all).contains(listed), "{}", plan(all));
        assert_eq!(texts(&query(all)).len(), 2000);
    }

    /// With the subject known only when the query runs (a generic plan's parameter, a lateral
    /// reference), a plain SELECT becomes two copies, one looking the few allowed documents up by
    /// key and one checking rows as before, of which only one runs; results are as the function
    /// call gives them, also for hidden sort keys, DESC NULLS FIRST, LIMIT and OFFSET. An aggregate
    /// is not copied.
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
        let plan = texts("explain (costs off) execute late('alice')").join("\n");
        assert!(
            plan.contains("Index Cond: (id = ANY") && plan.contains("One-Time Filter"),
            "{plan}"
        );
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
        assert!(
            !texts(&format!("explain (costs off) {count}"))
                .join("\n")
                .contains("One-Time Filter: ((NOT")
        );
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
