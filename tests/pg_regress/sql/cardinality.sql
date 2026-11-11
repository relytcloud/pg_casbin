-- Plans for inlined enforce(): the user's roles come from the role closure (index on member), once
-- per query as an array, and their rules from one index scan over that array (one index led by
-- each rule column bound to a request field). The estimates cannot see the number of roles or of
-- their rules; when the documents allowed are at most pgcasbin.candidate_limit, enforce lists
-- them for the plan to look up by key instead.
set max_parallel_workers_per_gather = 0;

select pgcasbin.create_model($$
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
$$, 'card');

create table docs (id text primary key, body text);
insert into docs select 'doc' || g, repeat('x', 50) from generate_series(1, 20000) g;

-- alice's role grants 5 documents, bob's 15000.
insert into pgcasbin.rule_card__p (sub, obj, act) select 'reader', 'doc' || g, 'read' from generate_series(1, 5) g;
insert into pgcasbin.rule_card__p (sub, obj, act) select 'staff', 'doc' || g, 'read' from generate_series(1, 15000) g;
insert into pgcasbin.rule_card__g (member, role) values ('alice', 'reader'), ('bob', 'staff');

-- carol has one small team, dave 200 teams of 50 documents each.
insert into pgcasbin.rule_card__p (sub, obj, act)
  select 'team' || t, 'doc' || (t * 50 + d), 'write' from generate_series(1, 200) t, generate_series(1, 50) d;
insert into pgcasbin.rule_card__g (member, role) values ('carol', 'team1');
insert into pgcasbin.rule_card__g (member, role) select 'dave', 'team' || t from generate_series(1, 200) t;

analyze docs;
analyze pgcasbin.rule_card__p, pgcasbin.rule_card__g;
analyze pgcasbin._role_closure_card__g;

-- alice's role grants 5 documents, which are listed and looked up by key; bob's 15000 are too
-- many: roles, then an index lookup of their rules, hashed against docs.
explain (costs off) select id from docs d where pgcasbin.enforce(array['alice', d.id, 'read'], 'card');
explain (costs off) select id from docs d where pgcasbin.enforce(array['bob', d.id, 'read'], 'card');

-- So do carol's one role (50 documents) and dave's 200 (10000).
explain (costs off) select id from docs d where pgcasbin.enforce(array['carol', d.id, 'write'], 'card');
explain (costs off) select id from docs d where pgcasbin.enforce(array['dave', d.id, 'write'], 'card');

-- A named model argument is inlined like a positional one.
explain (costs off) select id from docs d where pgcasbin.enforce(array['alice', d.id, 'read'], model => 'card');

-- A prepared statement plans per user the same way.
prepare readable(text) as select id from docs d where pgcasbin.enforce(array[$1, d.id, 'read'], 'card');
explain (costs off) execute readable('alice');
explain (costs off) execute readable('bob');
deallocate readable;

-- The answers do not depend on the plan.
select u, (select count(*) from docs d where pgcasbin.enforce(array[u, d.id, a], 'card')) as inlined,
       (select count(*) from docs d where pgcasbin.enforce(array[u, d.id, a], 'card' || '')) as called
from (values ('alice', 'read'), ('bob', 'read'), ('carol', 'write'), ('dave', 'write')) v(u, a);

-- A top-k checks the best rows first when that is cheaper than sorting every allowed row (see
-- pgcasbin.overfetch). With no index to read documents in order it is not, so the query runs as
-- written.
explain (costs off)
select id from docs d where pgcasbin.enforce(array['bob', d.id, 'read'], 'card')
order by md5(id) limit 10;

drop table docs;
select pgcasbin.drop_model('card');
