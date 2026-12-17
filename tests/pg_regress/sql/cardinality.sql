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

-- A key cast to text is compared in its own type, with the rule objects a key is written as: '7',
-- but not '007' or 'x'. Listed from allow rules by equality, they are the documents allowed, so
-- no check follows.
create table numbered (id int primary key);
insert into numbered select generate_series(1, 100);
insert into pgcasbin.rule_card__p (sub, obj, act)
  values ('frank', '7', 'read'), ('frank', '007', 'read'), ('frank', '08', 'read'), ('frank', 'x', 'read');
explain (costs off) select id from numbered n where pgcasbin.enforce(array['frank', n.id::text, 'read'], 'card');
select id from numbered n where pgcasbin.enforce(array['frank', n.id::text, 'read'], 'card');
set pgcasbin.candidate_limit = 0;
select id from numbered n where pgcasbin.enforce(array['frank', n.id::text, 'read'], 'card');
reset pgcasbin.candidate_limit;

-- So is a key under a prefix that is the same for every row, with the rule objects starting with
-- the prefix: 'n:7' and 'n:9', but not '7' or 'm:8'. A NULL prefix allows nothing.
insert into pgcasbin.rule_card__p (sub, obj, act)
  values ('grace', 'n:7', 'read'), ('grace', 'n:9', 'read'), ('grace', 'n:x', 'read'),
         ('grace', '7', 'read'), ('grace', 'm:8', 'read');
-- How the rules are listed depends on the database's collation, so only the lookup is shown.
do $$
declare line text;
begin
  for line in explain (costs off)
    select id from numbered n where pgcasbin.enforce(array['grace', 'n:' || n.id::text, 'read'], 'card')
  loop
    if line ~ 'numbered|Cond: \(id' then raise notice '%', line; end if;
  end loop;
end $$;
select id from numbered n where pgcasbin.enforce(array['grace', 'n:' || n.id::text, 'read'], 'card');
prepare prefixed(text) as
  select id from numbered n where pgcasbin.enforce(array['grace', $1 || ':' || n.id::text, 'read'], 'card');
set plan_cache_mode = force_generic_plan;
execute prefixed('n');
execute prefixed('m');
execute prefixed(null);
reset plan_cache_mode;
deallocate prefixed;
set pgcasbin.candidate_limit = 0;
select id from numbered n where pgcasbin.enforce(array['grace', 'n:' || n.id::text, 'read'], 'card');
reset pgcasbin.candidate_limit;
drop table numbered;

-- A top-k checks the best rows first when that is cheaper than sorting every allowed row (see
-- pgcasbin.overfetch). With no index to read documents in order it is not, so the query runs as
-- written.
explain (costs off)
select id from docs d where pgcasbin.enforce(array['bob', d.id, 'read'], 'card')
order by md5(id) limit 10;

-- Decided by priority, a document takes the first matching rule's effect. frank may read every
-- document but 2000 named ones, too many to list, so a query reading all its rows decides their
-- distinct keys by joins with the rules, once, instead of looking the rules up for each row.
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
do $$
declare line text;
begin
  for line in explain (costs off)
    select count(*) from docs d where pgcasbin.enforce(array['frank', d.id, 'read'], 'ranked')
  loop
    if line ~ 'CTE (rows|keys)$|Scan on (docs|decided)' then raise notice '%', ltrim(line, ' ->'); end if;
  end loop;
end $$;
select count(*) from docs d where pgcasbin.enforce(array['frank', d.id, 'read'], 'ranked');
select count(*) from docs d where pgcasbin.enforce(array['frank', d.id, 'read'], 'ranked' || '');
-- A query that looks documents up by key checks each.
select id from docs d where id in ('doc7', 'doc20000') and pgcasbin.enforce(array['frank', d.id, 'read'], 'ranked');
select pgcasbin.drop_model('ranked');

drop table docs;
select pgcasbin.drop_model('card');
