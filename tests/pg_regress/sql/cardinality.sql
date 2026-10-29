-- Plans for inlined enforce(): the user's roles come from the role closure (index on member) and
-- lead to their rules (one index led by each rule column bound to a request field). The planner
-- estimates from per-table statistics, so the number of roles a member has shapes the plan; how
-- many rules those roles grant lives in another table, which the estimates cannot see.
set max_parallel_workers_per_gather = 0;

select casbin.create_model($$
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
select casbin.add_policies(array(select array['reader', 'doc' || g, 'read'] from generate_series(1, 5) g), model => 'card');
select casbin.add_policies(array(select array['staff', 'doc' || g, 'read'] from generate_series(1, 15000) g), model => 'card');
select casbin.add_roles(array[array['alice', 'reader'], array['bob', 'staff']], model => 'card');

-- carol has one small team, dave 200 teams of 50 documents each.
select casbin.add_policies(array(
  select array['team' || t, 'doc' || (t * 50 + d), 'write'] from generate_series(1, 200) t, generate_series(1, 50) d),
  model => 'card');
select casbin.add_role(array['carol', 'team1'], model => 'card');
select casbin.add_roles(array(select array['dave', 'team' || t] from generate_series(1, 200) t), model => 'card');

analyze docs;
analyze casbin.rule;
analyze casbin.role_closure;

-- alice's role grants 5 documents and bob's 15000, yet both get the same plan: roles, then an
-- index-only lookup of their rules, hashed against docs.
explain (costs off) select id from docs d where casbin.enforce(array['alice', d.id, 'read'], 'card');
explain (costs off) select id from docs d where casbin.enforce(array['bob', d.id, 'read'], 'card');

-- The number of roles does show: carol's one role looks its rules up through the index, dave's
-- 200 roles switch that step to a hash join over the rules.
explain (costs off) select id from docs d where casbin.enforce(array['carol', d.id, 'write'], 'card');
explain (costs off) select id from docs d where casbin.enforce(array['dave', d.id, 'write'], 'card');

-- A prepared statement plans per user the same way.
prepare readable(text) as select id from docs d where casbin.enforce(array[$1, d.id, 'read'], 'card');
explain (costs off) execute readable('alice');
explain (costs off) execute readable('bob');
deallocate readable;

-- The answers do not depend on the plan.
select u, (select count(*) from docs d where casbin.enforce(array[u, d.id, a], 'card')) as inlined,
       (select count(*) from docs d where casbin.enforce(array[u, d.id, a], 'card' || '')) as called
from (values ('alice', 'read'), ('bob', 'read'), ('carol', 'write'), ('dave', 'write')) v(u, a);

drop table docs;
select casbin.drop_model('card');
