-- Top-k full-text search over the items a user may read, with a ParadeDB (pg_search) BM25 index.
-- pg_search ranks inside the index only when LIMIT sits right above its scan. With enforce
-- inlined as a semi-join it would return every match, unordered, for a top-N sort; the query
-- checks its best matches first instead (see pgcasbin.overfetch).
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

-- For u50 and u10 the scan ranks inside the index, and its best 100 matches are checked until 10
-- are allowed. The items of u1 and u01 are few enough for enforce to list them, and the list
-- is all the check would allow, so pg_search filters by their keys and ranks inside the index,
-- reading k rows.
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array['u50', item.id::text, 'read'], 'docs')
order by pdb.score(id) desc, id
limit 10;
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array['u10', item.id::text, 'read'], 'docs')
order by pdb.score(id) desc, id
limit 10;
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array['u1', item.id::text, 'read'], 'docs')
order by pdb.score(id) desc, id
limit 10;
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array['u01', item.id::text, 'read'], 'docs')
order by pdb.score(id) desc, id
limit 10;

-- Two checks are post-filtered as one: the best matches that both allow.
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array['u50', item.id::text, 'read'], 'docs')
  and pgcasbin.enforce(array['u10', item.id::text, 'read'], 'docs')
order by pdb.score(id) desc, id
limit 10;
select array(select id from item
    where body ||| 'w7 w8' and pgcasbin.enforce(array['u50', item.id::text, 'read'], 'docs')
      and pgcasbin.enforce(array['u10', item.id::text, 'read'], 'docs')
    order by pdb.score(id) desc, id limit 10)
  = array(select id from item
    where body ||| 'w7 w8' and id = any(array(select id from allowed where sub = 'u10'))
    order by pdb.score(id) desc, id limit 10) as same;

-- A generic plan, taking the user as a parameter, holds a copy for few items and one for many,
-- and runs one: for u01 the first, ranking inside the index among the items listed.
set plan_cache_mode = force_generic_plan;
prepare search(text) as
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array[$1, item.id::text, 'read'], 'docs')
order by pdb.score(id) desc, id
limit 10;
explain (analyze, costs off, timing off, summary off) execute search('u01');
execute search('u50');
execute search('u01');
deallocate search;
select u.sub, array(select id from item
    where body ||| 'w7 w8' and id = any(array(select id from allowed where allowed.sub = u.sub))
    order by pdb.score(id) desc, id limit 10) as expected
from (values ('u50'), ('u01')) u(sub);
reset plan_cache_mode;

-- As written, the scan returns all 4364 matches, and a hash join keeps those the user may read.
set pgcasbin.overfetch = 0;
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array['u50', item.id::text, 'read'], 'docs')
order by pdb.score(id) desc, id
limit 10;
reset pgcasbin.overfetch;

-- As pgcasbin._candidates(), the items are joined rather than filtered inside the index.
set pgcasbin.candidate_form = 'srf';
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array['u01', item.id::text, 'read'], 'docs')
order by pdb.score(id) desc, id
limit 10;
reset pgcasbin.candidate_form;

-- The same plan as with the permitted items given as an array.
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and id = any(array(select id from allowed where sub = 'u01'))
order by pdb.score(id) desc, id
limit 10;

-- The results are the top 10 matches among the permitted items, from whichever round gives
-- them; for u5 none does, so the query runs as written.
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

drop table item, allowed, u5;
select pgcasbin.drop_model('docs');
drop extension pg_search, vector;
