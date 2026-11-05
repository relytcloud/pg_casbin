-- Top-k vector search over the items a user may read, with a pgvecto.rs HNSW index. enforce is
-- inlined as a semi-join, so the index scan streams in distance order and stops after k
-- permitted rows instead of ranking every permitted item or every item.
create extension vectors;
set search_path = public, vectors;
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
create table item (id text primary key, folder int, emb vector(8));
insert into item select 'i' || i, i % 100, array(select random() from generate_series(1, 8) where i > 0)::real[]::vector
from generate_series(1, 10000) i;
create index item_emb_idx on item using vectors (emb vector_l2_ops) with (options = $$[indexing.hnsw]$$);
select pgcasbin.add_roles(array(select array[id, 'f' || folder] from item), gtype => 'g2', model => 'docs');
select pgcasbin.add_policies(array(
  select array['u50', 'f' || f, 'read'] from generate_series(0, 49) f union all
  select array['u10', 'f' || f, 'read'] from generate_series(0, 9) f union all
  select array['u1', 'f7', 'read'] union all
  select array['u01', 'i' || i, 'read'] from generate_series(1001, 1010) i
), model => 'docs');
analyze;

-- The items each user may read, written out independently of the model.
create table allowed (sub text, id text);
insert into allowed
select 'u50', id from item where folder < 50 union all
select 'u10', id from item where folder < 10 union all
select 'u1', id from item where folder = 7 union all
select 'u01', 'i' || i from generate_series(1001, 1010) i;

-- u50 and u10 read many items: the index scan streams, reading about k / selectivity rows. The
-- 100 items of u1 and the 10 of u01 are few enough for enforce to list them (see
-- pgcasbin.candidate_limit), so the plan looks them up by key and ranks them.
explain (analyze, costs off, timing off, summary off)
select id from item
where pgcasbin.enforce(array['u50', item.id, 'read'], 'docs')
order by emb <-> '[0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5]'
limit 10;
explain (analyze, costs off, timing off, summary off)
select id from item
where pgcasbin.enforce(array['u10', item.id, 'read'], 'docs')
order by emb <-> '[0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5]'
limit 10;
explain (analyze, costs off, timing off, summary off)
select id from item
where pgcasbin.enforce(array['u1', item.id, 'read'], 'docs')
order by emb <-> '[0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5]'
limit 10;
explain (analyze, costs off, timing off, summary off)
select id from item
where pgcasbin.enforce(array['u01', item.id, 'read'], 'docs')
order by emb <-> '[0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5]'
limit 10;

-- With pgcasbin.candidate_form = 'srf', the items come from pgcasbin._candidates(), whose row
-- count the planner knows.
set pgcasbin.candidate_form = 'srf';
explain (analyze, costs off, timing off, summary off)
select id from item
where pgcasbin.enforce(array['u01', item.id, 'read'], 'docs')
order by emb <-> '[0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5]'
limit 10;
reset pgcasbin.candidate_form;

-- Every result is permitted, and the results are the exact top 10 of the permitted items, up to
-- the index's approximation.
create table ann as
select u.sub, t.id from (values ('u50'), ('u10'), ('u1'), ('u01')) u(sub), lateral (
  select id from item
  where pgcasbin.enforce(array[u.sub, item.id, 'read'], 'docs')
  order by emb <-> '[0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5]'
  limit 10) t;
create table exact as
select u.sub, t.id from (values ('u50'), ('u10'), ('u1'), ('u01')) u(sub), lateral (
  select id from item
  where id in (select id from allowed where allowed.sub = u.sub)
  order by (emb <-> '[0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5]') + 0
  limit 10) t;
select sub, count(*) as results,
  bool_and((sub, id) in (select * from allowed)) as permitted,
  count(*) filter (where (sub, id) in (select * from exact)) >= 9 as recall_90
from ann group by sub order by sub;

drop table item, allowed, ann, exact;
select pgcasbin.drop_model('docs');
drop extension vectors;
