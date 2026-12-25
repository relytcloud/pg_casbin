-- Plans for inlined enforce(): the rows join the documents the rules allow. The user's roles come
-- from the role closure, and their rules from the rule table joined with it (one index led by
-- each rule column bound to a request field).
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

-- alice's role grants 5 documents, bob's 15000: roles, then an index lookup of their rules,
-- joined with docs.
set client_min_messages = debug1;
explain (costs off) select id from docs d where pgcasbin.enforce(array['alice', d.id, 'read'], 'card');
reset client_min_messages;
set client_min_messages = debug1;
explain (costs off) select id from docs d where pgcasbin.enforce(array['bob', d.id, 'read'], 'card');
reset client_min_messages;

-- So do carol's one role (50 documents) and dave's 200 (10000).
set client_min_messages = debug1;
explain (costs off) select id from docs d where pgcasbin.enforce(array['carol', d.id, 'write'], 'card');
reset client_min_messages;
set client_min_messages = debug1;
explain (costs off) select id from docs d where pgcasbin.enforce(array['dave', d.id, 'write'], 'card');
reset client_min_messages;

-- A named model argument is inlined like a positional one.
set client_min_messages = debug1;
explain (costs off) select id from docs d where pgcasbin.enforce(array['alice', d.id, 'read'], model => 'card');
reset client_min_messages;

-- Either of two actions on a document: one join with the documents either allows.
set client_min_messages = debug1;
explain (costs off) select id from docs d
where pgcasbin.enforce(array['carol', d.id, 'read'], 'card') or pgcasbin.enforce(array['carol', d.id, 'write'], 'card');
reset client_min_messages;

-- A prepared statement plans per user the same way.
prepare readable(text) as select id from docs d where pgcasbin.enforce(array[$1, d.id, 'read'], 'card');
set client_min_messages = debug1;
explain (costs off) execute readable('alice');
reset client_min_messages;
set client_min_messages = debug1;
explain (costs off) execute readable('bob');
reset client_min_messages;
deallocate readable;

-- The answers do not depend on the plan.
select u, (select count(*) from docs d where pgcasbin.enforce(array[u, d.id, a], 'card')) as inlined,
       (select count(*) from docs d where pgcasbin.enforce(array[u, d.id, a], 'card' || '')) as called
from (values ('alice', 'read'), ('bob', 'read'), ('carol', 'write'), ('dave', 'write')) v(u, a);

-- A key cast to text joins by its column the rule objects written as its values are: '7', but
-- not '007' or 'x'.
create table numbered (id int primary key);
insert into numbered select generate_series(1, 100);
insert into pgcasbin.rule_card__p (sub, obj, act)
  values ('frank', '7', 'read'), ('frank', '007', 'read'), ('frank', '08', 'read'), ('frank', 'x', 'read');
set client_min_messages = debug1;
explain (costs off) select id from numbered n where pgcasbin.enforce(array['frank', n.id::text, 'read'], 'card');
reset client_min_messages;
select id from numbered n where pgcasbin.enforce(array['frank', n.id::text, 'read'], 'card');

-- So is a key under a prefix that is the same for every row, with the rule objects starting with
-- the prefix: 'n:7' and 'n:9', but not '7' or 'm:8'. A NULL prefix allows nothing.
insert into pgcasbin.rule_card__p (sub, obj, act)
  values ('grace', 'n:7', 'read'), ('grace', 'n:9', 'read'), ('grace', 'n:x', 'read'),
         ('grace', '7', 'read'), ('grace', 'm:8', 'read');
set client_min_messages = debug1;
explain (costs off)
select id from numbered n where pgcasbin.enforce(array['grace', 'n:' || n.id::text, 'read'], 'card');
reset client_min_messages;
select id from numbered n where pgcasbin.enforce(array['grace', 'n:' || n.id::text, 'read'], 'card');
prepare prefixed(text) as
  select id from numbered n where pgcasbin.enforce(array['grace', $1 || ':' || n.id::text, 'read'], 'card');
set plan_cache_mode = force_generic_plan;
execute prefixed('n');
execute prefixed('m');
execute prefixed(null);
reset plan_cache_mode;
deallocate prefixed;
select id from numbered n where pgcasbin.enforce(array['grace', 'n:' || n.id::text, 'read'], 'card');
drop table numbered;

-- A top-k joins its rows with the documents allowed, then sorts them.
set client_min_messages = debug1;
explain (costs off)
select id from docs d where pgcasbin.enforce(array['bob', d.id, 'read'], 'card')
order by md5(id) limit 10;
reset client_min_messages;

-- Decided by priority, a document takes the first matching rule's effect. frank may read every
-- document but 2000 named ones.
select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act, eft, priority
[role_definition]
g = _, _
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = g(r.sub, p.sub) && keyMatch(r.obj, p.obj) && r.act == p.act
$$, 'ranked');
insert into pgcasbin.rule_ranked__p (sub, obj, act, eft, priority) values ('staff', 'doc*', 'read', 'allow', '9');
insert into pgcasbin.rule_ranked__p (sub, obj, act, eft, priority)
  select 'staff', 'doc' || g, 'read', 'deny', '1' from generate_series(1, 2000) g;
insert into pgcasbin.rule_ranked__g (member, role) values ('frank', 'staff');
analyze pgcasbin.rule_ranked__p;
select count(*) from docs d where pgcasbin.enforce(array['frank', d.id, 'read'], 'ranked');
select count(*) from docs d where pgcasbin.enforce(array['frank', d.id, 'read'], 'ranked' || '');
-- A query that looks documents up by key decides those alone.
select id from docs d where id in ('doc7', 'doc20000') and pgcasbin.enforce(array['frank', d.id, 'read'], 'ranked');
-- A top-k in the order of an index filters its rows by the documents the rules allow, and
-- stops at the limit, or fetches the documents by key where the rules name few and too few
-- of the first rows are theirs.
set client_min_messages = debug1;
explain (costs off)
select id from docs d where pgcasbin.enforce(array['frank', d.id, 'read'], 'ranked')
order by id limit 10;
reset client_min_messages;
select id from docs d where pgcasbin.enforce(array['frank', d.id, 'read'], 'ranked')
order by id limit 3;
select pgcasbin.drop_model('ranked');

-- Under deny-override the rules give the documents denied. The rows are filtered by them, hashed
-- once, and a top-k stops at its limit.
select pgcasbin.create_model($$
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
$$, 'barred');
insert into pgcasbin.rule_barred__p (sub, obj, act, eft)
  select 'staff', 'doc' || g, 'read', 'deny' from generate_series(1, 2000) g;
insert into pgcasbin.rule_barred__g (member, role) values ('frank', 'staff');
analyze pgcasbin.rule_barred__p;
set client_min_messages = debug1;
explain (costs off)
select id from docs d where pgcasbin.enforce(array['frank', d.id, 'read'], 'barred')
order by id limit 10;
reset client_min_messages;
select count(*) from docs d where pgcasbin.enforce(array['frank', d.id, 'read'], 'barred');
select count(*) from docs d where pgcasbin.enforce(array['frank', d.id, 'read'], 'barred' || '');
select pgcasbin.drop_model('barred');

drop table docs;
select pgcasbin.drop_model('card');
