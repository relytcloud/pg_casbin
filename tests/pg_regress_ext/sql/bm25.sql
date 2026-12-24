-- Top-k full-text search over the items a user may read, with a ParadeDB (pg_search) BM25 index.
-- enforce is inlined as a semi-join with the items allowed among the matches: the scan returns
-- every match, and the allowed ones are sorted for the top k.
create extension pg_search cascade;
set max_parallel_workers_per_gather = 0;

select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act
$$, 'docs');

-- 10000 items in 100 folders. u50, u10 and u1 read 50, 10 and 1 folders; u01 reads 10 items, and
-- u5 reads 1100 of which 5 match the search below.
select setseed(0.5);
create table item (id int primary key, folder int, body text);
insert into item select i, i % 100,
  (select string_agg('w' || floor(random() * 50)::int, ' ') from generate_series(1, 5 + i % 20))
from generate_series(1, 10000) i;
create index item_bm25_idx on item using paradedb (id, body);
insert into pgcasbin.rule_docs__g2 (member, role) select id::text, 'f' || folder from item;
insert into pgcasbin.rule_docs__p (sub, obj, act)
  select 'u50', 'f' || f, 'read' from generate_series(0, 49) f union all
  select 'u10', 'f' || f, 'read' from generate_series(0, 9) f union all
  select 'u1', 'f7', 'read' union all
  select 'u01', i::text, 'read' from generate_series(1001, 1010) i;
create table u5 as
  (select id from item where body ||| 'w7 w8' order by id limit 5) union all
  (select id from item where id not in (select id from item where body ||| 'w7 w8') order by id limit 1095);
insert into pgcasbin.rule_docs__p (sub, obj, act) select 'u5', id::text, 'read' from u5;
analyze;

-- The items each user may read, written out independently of the model.
create table allowed (sub text, id int);
insert into allowed
select 'u50', id from item where folder < 50 union all
select 'u10', id from item where folder < 10 union all
select 'u1', id from item where folder = 7 union all
select 'u01', i from generate_series(1001, 1010) i union all
select 'u5', id from u5;

-- Users who may read many items and few.
set client_min_messages = debug1;
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array['u50', item.id::text, 'read'], 'docs')
order by pdb.score(id) desc, id
limit 10;
reset client_min_messages;
set client_min_messages = debug1;
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array['u10', item.id::text, 'read'], 'docs')
order by pdb.score(id) desc, id
limit 10;
reset client_min_messages;
set client_min_messages = debug1;
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array['u1', item.id::text, 'read'], 'docs')
order by pdb.score(id) desc, id
limit 10;
reset client_min_messages;
set client_min_messages = debug1;
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array['u01', item.id::text, 'read'], 'docs')
order by pdb.score(id) desc, id
limit 10;
reset client_min_messages;

-- Two checks: the best matches that both allow.
set client_min_messages = debug1;
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array['u50', item.id::text, 'read'], 'docs')
  and pgcasbin.enforce(array['u10', item.id::text, 'read'], 'docs')
order by pdb.score(id) desc, id
limit 10;
reset client_min_messages;
select array(select id from item
    where body ||| 'w7 w8' and pgcasbin.enforce(array['u50', item.id::text, 'read'], 'docs')
      and pgcasbin.enforce(array['u10', item.id::text, 'read'], 'docs')
    order by pdb.score(id) desc, id limit 10)
  = array(select id from item
    where body ||| 'w7 w8' and id = any(array(select id from allowed where sub = 'u10'))
    order by pdb.score(id) desc, id limit 10) as same;

-- A generic plan, taking the user as a parameter.
set plan_cache_mode = force_generic_plan;
prepare search(text) as
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array[$1, item.id::text, 'read'], 'docs')
order by pdb.score(id) desc, id
limit 10;
set client_min_messages = debug1;
explain (analyze, costs off, timing off, summary off) execute search('u01');
reset client_min_messages;
execute search('u50');
execute search('u01');
deallocate search;
select u.sub, array(select id from item
    where body ||| 'w7 w8' and id = any(array(select id from allowed where allowed.sub = u.sub))
    order by pdb.score(id) desc, id limit 10) as expected
from (values ('u50'), ('u01')) u(sub);
reset plan_cache_mode;

-- The scan returns all 4364 matches, and a join keeps those the user may read.
set client_min_messages = debug1;
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array['u50', item.id::text, 'read'], 'docs')
order by pdb.score(id) desc, id
limit 10;
reset client_min_messages;

-- The search with the permitted items given as an array.
set client_min_messages = debug1;
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and id = any(array(select id from allowed where sub = 'u01'))
order by pdb.score(id) desc, id
limit 10;
reset client_min_messages;

-- The results are the top 10 matches among the permitted items.
select u.sub, count(t.id) as results,
  array_agg(t.id order by t.score desc, t.id)
  = array(select id from item
    where body ||| 'w7 w8' and id = any(array(select id from allowed where allowed.sub = u.sub))
    order by pdb.score(id) desc, id limit 10) as same
from (values ('u50'), ('u10'), ('u1'), ('u01'), ('u5')) u(sub), lateral (
  select id, pdb.score(id) as score from item
  where body ||| 'w7 w8' and pgcasbin.enforce(array[u.sub, item.id::text, 'read'], 'docs')
  order by pdb.score(id) desc, id limit 10) t
group by u.sub order by u.sub;
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array['u5', item.id::text, 'read'], 'docs')
order by pdb.score(id) desc, id
limit 10;

-- A scan computes pdb.score only when it is pg_search's own, and pg_search takes a scan only
-- with quals it can evaluate. An inlined check is a join with the keys allowed, or one filter by
-- them that holds its tests for NULL: pg_search takes the scan with either.
select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
r2 = sub, obj, act
[policy_definition]
p = sub, obj, act, eft, priority
p2 = sub, obj, act, eft, priority
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = priority(p.eft) || deny
e2 = priority(p.eft) || deny
[matchers]
m = g(r.sub, p.sub) && r.act == p.act && keyMatch(r.obj, p.obj)
m2 = (p2.sub == "*" || g(r2.sub, p2.sub)) && r2.act == p2.act && (keyMatch(r2.obj, p2.obj) || g2(r2.obj, p2.obj))
$$, 'ranked');
-- owner reads every folder, some reads 30 named ones, and a boundary denies both folder 3.
insert into pgcasbin.rule_ranked__p (sub, obj, act, eft, priority)
  select 'owners', 'folder:*', 'read', 'allow', '9' union all
  select 'some', 'folder:' || f, 'read', 'allow', '5' from generate_series(1, 30) f;
insert into pgcasbin.rule_ranked__p2 (sub, obj, act, eft, priority)
  select '*', '*', 'read', 'allow', '99' union all
  select 'boundary', 'folder:3', 'read', 'deny', '1';
insert into pgcasbin.rule_ranked__g (member, role)
  values ('owner', 'owners'), ('owner', 'boundary'), ('some', 'boundary');
analyze pgcasbin.rule_ranked__p, pgcasbin.rule_ranked__p2;

-- The rows of `checked`, a search with checks returning id and score, whether each has the
-- score the search alone gives it, and whether they are the rows of the search with the checks
-- run per row.
create function scored(checked text)
returns table (results bigint, scores_intact boolean, as_per_row boolean)
language plpgsql set paradedb.planner_warnings = off set client_min_messages = warning as $$
begin
  return query execute format(
    'select count(*), coalesce(bool_and(c.s is not distinct from a.s and c.s is not null), true),
       array(select id from (%1$s) c order by id) = array(select id from (%2$s) r order by id)
     from (%1$s) c left join (select id, pdb.score(id) as s from item where body ||| ''w7 w8'') a
       using (id)', checked, regexp_replace(checked, $r$'(ranked|either|barred)'$r$, $r$'\1' || ''$r$, 'g'));
end $$;
-- Whether pg_search scans item wherever `statement` reads it.
create function scans_are_own(statement text) returns boolean language plpgsql as $$
declare plan jsonb;
begin
  execute 'explain (format json, costs off) ' || statement into plan;
  return exists (select from jsonb_path_query(plan, '$.** ? (@."Node Type" == "Custom Scan")'))
    and not exists (select from jsonb_path_query(plan,
      '$.** ? (@."Index Name" == "item_bm25_idx")'));
end $$;

-- Two checks decided by priority on a prefixed key, ranked by score: the best matches and all
-- matches.
create view ranked_searches as
select u.sub, s.shape, format(
  'select id, pdb.score(id) as s from item where body ||| ''w7 w8''
     and pgcasbin.enforce(array[%1$L, ''folder:'' || item.folder, ''read''], ''ranked'')
     and pgcasbin.enforce(array[%1$L, ''folder:'' || item.folder, ''read''], ''ranked'', ''2'')%2$s',
  u.sub, s.tail) as search
from (values ('owner'), ('some'), ('nobody')) u(sub),
  (values ('top 20', ' order by s desc, id limit 20'), ('all', '')) s(shape, tail);
select sub, shape, (scored(search)).*, scans_are_own(search)
from ranked_searches order by sub, shape;

-- Other shapes of a check: a key that is an expression, a request not written as ARRAY[..], a
-- request reading no row, and a rule matching in either of two ways.
select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.act == p.act && (keyMatch(r.obj, p.obj) || g2(r.obj, p.obj))
$$, 'either');
insert into pgcasbin.rule_either__p (sub, obj, act)
  values ('owner', 'folder:1*', 'read'), ('owner', 'odd', 'read');
insert into pgcasbin.rule_either__g2 (member, role)
  select 'folder:' || f, 'odd' from generate_series(1, 99, 2) f;
select q.shape, (scored(q.search)).*, scans_are_own(q.search)
from (values ('key expression', 'array[''owner'', ''folder:'' || (item.folder + 0), ''read''], ''ranked'''),
    ('request expression', 'array_append(array[''owner'', ''folder:'' || item.folder], ''read''), ''ranked'''),
    ('constant request', 'array[''owner'', ''folder:1'', ''read''], ''ranked'''),
    ('either way', 'array[''owner'', ''folder:'' || item.folder, ''read''], ''either''')) c(shape, request),
  lateral (select c.shape, format(
    'select id, pdb.score(id) as s from item where body ||| ''w7 w8'' and pgcasbin.enforce(%s)
     order by s desc, id limit 20', c.request) as search) q
order by q.shape;

-- Under deny-override the rules give the folders denied, which filter the rows of the search.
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
  select 'some', 'folder:' || f, 'read', 'deny' from generate_series(1, 60) f;
select s.shape, (scored(q.search)).*, scans_are_own(q.search)
from (values ('top 20', ' order by s desc, id limit 20'), ('all', '')) s(shape, tail),
  lateral (select format(
    'select id, pdb.score(id) as s from item where body ||| ''w7 w8''
       and pgcasbin.enforce(array[''some'', ''folder:'' || item.folder, ''read''], ''barred'')%s',
    s.tail) as search) q
order by s.shape;

-- The best matches are filtered by the folders the rules allow, under a test that there is one.
-- A check with a rule that denies decides the folders of one copy of the search.
set client_min_messages = debug1;
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array['some', 'folder:' || item.folder, 'read'], 'ranked')
  and pgcasbin.enforce(array['some', 'folder:' || item.folder, 'read'], 'ranked', '2')
order by pdb.score(id) desc, id
limit 10;
reset client_min_messages;

-- A generic plan tests that the parameter is not NULL within the filter: a qual that tests an
-- expression for NULL is not one pg_search takes a scan with.
set plan_cache_mode = force_generic_plan;
prepare ranked(text) as
select id, pdb.score(id) as s from item
where body ||| 'w7 w8' and pgcasbin.enforce(array[$1, 'folder:' || item.folder, 'read'], 'ranked')
  and pgcasbin.enforce(array[$1, 'folder:' || item.folder, 'read'], 'ranked', '2')
order by s desc, id limit 20;
create temp table generic as execute ranked('some');
set client_min_messages = warning;
select s.results, s.scores_intact, scans_are_own($$execute ranked('some')$$),
  array(select id from generic order by id) = array(select id from (
    select id, pdb.score(id) as s from item
    where body ||| 'w7 w8' and pgcasbin.enforce(array['some', 'folder:' || item.folder, 'read'], 'ranked' || '')
      and pgcasbin.enforce(array['some', 'folder:' || item.folder, 'read'], 'ranked' || '', '2')
    order by s desc, id limit 20) per_row order by id) as as_per_row
from scored('select * from generic') s;
reset client_min_messages;
deallocate ranked;
reset plan_cache_mode;

drop view ranked_searches;
drop function scored(text), scans_are_own(text);
drop table item, allowed, u5, generic;
select pgcasbin.drop_model(name) from (values ('docs'), ('ranked'), ('either'), ('barred')) m(name);
drop extension pg_search, vector;
