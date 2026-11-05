-- Top-k full-text search over the items a user may read, with a ParadeDB (pg_search) BM25 index.
-- pg_search ranks inside the index only when LIMIT sits right above its scan, so with enforce
-- inlined as a semi-join it returns every match, unordered, and a top-N sort follows.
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

-- 10000 items in 100 folders. u50, u10 and u1 read 50, 10 and 1 folders; u01 reads 10 items.
select setseed(0.5);
create table item (id int primary key, folder int, body text);
insert into item select i, i % 100,
  (select string_agg('w' || floor(random() * 50)::int, ' ') from generate_series(1, 5 + i % 20))
from generate_series(1, 10000) i;
create index item_bm25_idx on item using paradedb (id, body);
select pgcasbin.add_roles(array(select array[id::text, 'f' || folder] from item), gtype => 'g2', model => 'docs');
select pgcasbin.add_policies(array(
  select array['u50', 'f' || f, 'read'] from generate_series(0, 49) f union all
  select array['u10', 'f' || f, 'read'] from generate_series(0, 9) f union all
  select array['u1', 'f7', 'read'] union all
  select array['u01', i::text, 'read'] from generate_series(1001, 1010) i
), model => 'docs');
analyze;

-- The items each user may read, written out independently of the model.
create table allowed (sub text, id int);
insert into allowed
select 'u50', id from item where folder < 50 union all
select 'u10', id from item where folder < 10 union all
select 'u1', id from item where folder = 7 union all
select 'u01', i from generate_series(1001, 1010) i;

-- For u50 and u10 the scan returns all 4364 matches, and a hash join keeps those the user may
-- read. The items of u1 and u01 are few enough for enforce to list them, so pg_search filters
-- its matches by their keys inside the index.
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

-- As pgcasbin._candidates(), the items are joined rather than filtered inside the index.
set pgcasbin.candidate_form = 'srf';
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and pgcasbin.enforce(array['u01', item.id::text, 'read'], 'docs')
order by pdb.score(id) desc, id
limit 10;
reset pgcasbin.candidate_form;

-- Given the permitted items as an array, pg_search filters and ranks inside the index and reads
-- only k rows: the plan a rewrite starting from the rules could produce.
explain (analyze, costs off, timing off, summary off)
select id from item
where body ||| 'w7 w8' and id = any(array(select id from allowed where sub = 'u01'))
order by pdb.score(id) desc, id
limit 10;

-- The results are the top 10 matches among the permitted items.
select u.sub,
  array(select id from item
    where body ||| 'w7 w8' and pgcasbin.enforce(array[u.sub, item.id::text, 'read'], 'docs')
    order by pdb.score(id) desc, id limit 10)
  = array(select id from item
    where body ||| 'w7 w8' and id = any(array(select id from allowed where allowed.sub = u.sub))
    order by pdb.score(id) desc, id limit 10) as same
from (values ('u50'), ('u10'), ('u1'), ('u01')) u(sub);

drop table item, allowed;
select pgcasbin.drop_model('docs');
drop extension pg_search, vector;
