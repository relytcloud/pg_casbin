-- The recall model (see recall.sql) over a dataset large enough for the planner to choose by
-- size: 100000 chunks of 20000 documents in dataset d1, as many chunks of other datasets, and
-- 50000 rules.
--  * few is granted 20 documents by name, many 5000, mixed 2000 but for 100 that rules deny;
--  * owner every document by a wildcard, and boundary is an owner whose boundary denies 500;
--  * project the dataset; nobody nothing.
set max_parallel_workers_per_gather = 0;

select pgcasbin.create_model($$
[request_definition]
r = sub, tenant, obj, act, parent
r2 = sub, tenant, obj, act, parent
[policy_definition]
p = sub, tenant, obj, act, eft, priority
p2 = sub, tenant, obj, act, eft, priority
[role_definition]
g = _, _, _
g2 = _, _, _
g3 = _, _, _
[policy_effect]
e = priority(p.eft) || deny
e2 = priority(p.eft) || deny
[matchers]
m = (p.tenant == r.tenant || p.tenant == "*") && g(r.sub, p.sub, r.tenant) && (r.act == p.act || p.act == "*" || g3(r.act, p.act, r.tenant)) && (keyMatch(r.obj, p.obj) || g2(r.obj, p.obj, r.tenant) || (r.parent != "" && g2(r.parent, p.obj, r.tenant)))
m2 = (p2.tenant == r2.tenant || p2.tenant == "*") && (p2.sub == "*" || g(r2.sub, p2.sub, r2.tenant)) && (r2.act == p2.act || p2.act == "*" || g3(r2.act, p2.act, r2.tenant)) && (keyMatch(r2.obj, p2.obj) || g2(r2.obj, p2.obj, r2.tenant) || (r2.parent != "" && g2(r2.parent, p2.obj, r2.tenant)))
$$, 'large', role_domain_wildcard => '*');

insert into pgcasbin.rule_large__p (sub, tenant, obj, act, eft, priority)
  select 'policy:owner', '*', 'doc:*', 'doc:read', 'allow', '21' union all
  select 'policy:member', '*', 'project:*', 'project:read', 'allow', '201' union all
  select 'policy:group.few', 't1', 'doc:t1:doc' || i, 'doc:read', 'allow', '201'
  from generate_series(1001, 1020) i union all
  select 'policy:user.many', 't1', 'doc:t1:doc' || i, 'doc:read', 'allow', '201'
  from generate_series(1, 5000) i union all
  select 'policy:user.project', 't1', 'project:t1:d1', 'doc:read', 'allow', '201' union all
  select 'policy:user.mixed', 't1', 'doc:t1:doc' || i, 'doc:read', 'allow', '201'
  from generate_series(1001, 3000) i union all
  select 'policy:user.mixed', 't1', o, 'doc:read', 'deny', '100'
  from unnest(array['doc:t1:doc2000', 'doc:t1:doc10*']) o union all
  select 'policy:user.o' || u, 't1', 'doc:t1:doc' || (u * 7 + j * 13) % 20000, 'doc:read', 'allow', '201'
  from generate_series(1, 2000) u, generate_series(1, 20) j union all
  select 'policy:user.x' || t, 'x' || t, 'doc:x' || t || ':doc1', 'doc:read', 'allow', '101'
  from generate_series(1, 300) t;
insert into pgcasbin.rule_large__p2 (sub, tenant, obj, act, eft, priority)
  select '*', '*', '*', '*', 'allow', '1999999' union all
  select 'boundary:b500', 't1', 'doc:t1:doc' || i, 'doc:read', 'deny', '24'
  from generate_series(1, 500) i union all
  select 'boundary:x' || t, 'x' || t, 'project:*', 'project:create', 'deny', '24'
  from generate_series(1, 50) t;
insert into pgcasbin.rule_large__g3 (member, role, dom) values
  ('doc:read', 'pkg:doc_read', '*'), ('project:read', 'pkg:project_read', '*');
insert into pgcasbin.rule_large__g (member, role, dom)
  select 'group:' || r, 'policy:' || r, t
  from unnest(array['owner', 'member']) r,
    (select 't1' union all select 'x' || t from generate_series(1, 300) t) t(t)
  union all
  select 'user:x' || t, r, 'x' || t
  from generate_series(1, 300) t, lateral unnest(array['group:owner', 'policy:user.x' || t]) r
  union all
  select 'user:' || u, 'group:member', 't1'
  from unnest(array['few', 'many', 'owner', 'project', 'boundary', 'nobody', 'mixed']) u
  union all
  select 'user:o' || u, r, 't1'
  from generate_series(1, 2000) u, lateral unnest(array['group:member', 'policy:user.o' || u]) r
  union all
  values ('user:few', 'group:few', 't1'),
    ('group:few', 'policy:group.few', 't1'),
    ('user:many', 'policy:user.many', 't1'),
    ('user:project', 'policy:user.project', 't1'),
    ('user:mixed', 'policy:user.mixed', 't1'),
    ('user:owner', 'group:owner', 't1'),
    ('user:boundary', 'group:owner', 't1'),
    ('user:boundary', 'boundary:b500', 't1');

-- 5 chunks per document: documents 0..19999 in d1, the others in other datasets.
create table large_chunk (id int primary key, dataset text not null, key text not null,
  score float8, body text);
insert into large_chunk
select i, case when i <= 100000 then 'd1' else 'd' || i % 10 + 2 end,
  'doc:t1:doc' || i % 20000 + case when i <= 100000 then 0 else 20000 end,
  (i * 7919 % 100003) / 100003.0, case when i % 1000 <> 2 then repeat('x', 100) end
from generate_series(1, 200000) i;
create index large_chunk_dataset on large_chunk (dataset);
create index large_chunk_dataset_key on large_chunk (dataset, key);

-- Statistics from every row, whoever analyzes: a sample would differ from run to run.
alter table large_chunk alter column id set statistics 1000;
alter table pgcasbin.rule_large__p alter column id set statistics 1000;
vacuum analyze large_chunk;
analyze pgcasbin.rule_large__p, pgcasbin.rule_large__p2, pgcasbin.rule_large__g, pgcasbin.rule_large__g3;
analyze pgcasbin._role_closure_large__g, pgcasbin._role_closure_large__g2, pgcasbin._role_closure_large__g3;

-- The chunks of d1 that `sub` may read, with both checks.
create function large_allowed_clause(sub text) returns text language sql as $$
  select format($q$from large_chunk
where dataset = 'd1'
  and pgcasbin.enforce(array[%1$L, 't1', key, 'doc:read', 'project:t1:d1'], 'large')
  and pgcasbin.enforce(array[%1$L, 't1', key, 'doc:read', 'project:t1:d1'], 'large', '2')$q$, sub)
$$;

-- The chunks each user may read, counted, and those the rules say.
select sub, allowed, expected from (values
  ('few', 100), ('many', 25000), ('mixed', 9500), ('owner', 100000), ('boundary', 97500),
  ('project', 100000), ('nobody', 0)) expected(sub, expected),
  lateral (select (xpath('/row/n/text()', query_to_xml(
    'select count(*) as n ' || large_allowed_clause('user:' || sub), false, true, '')))[1]::text::int
  ) counted(allowed)
order by expected, sub;

select large_allowed_clause('user:few') as few, large_allowed_clause('user:many') as many,
  large_allowed_clause('user:owner') as owner \gset

-- The top 5 by an expression that no index orders, as an exact vector search ranks them: of a
-- user granted few documents, with the query the checks are rewritten to, of one granted many,
-- and of one granted all.
set client_min_messages = debug1;
explain (costs off) select id :few order by 1 - score desc limit 5;
reset client_min_messages;
explain (costs off) select id :many order by 1 - score desc limit 5;
explain (costs off) select id :owner order by 1 - score desc limit 5;

-- The top 5 by a column that an index orders: the scan stops at the limit. The other branches
-- would filter the first rows for few documents, and then fetch their chunks by key.
-- Run once before, so that no catalog cache grows while its messages are shown.
explain (costs off) select id :many order by id limit 5 \g /dev/null
set client_min_messages = debug1;
explain (costs off) select id :many order by id limit 5;
reset client_min_messages;

-- The chunks of one document.
set client_min_messages = debug1;
explain (costs off) select id :many and key = 'doc:t1:doc7';
reset client_min_messages;

-- All the chunks, counted.
explain (costs off) select count(*) :few;
explain (costs off) select count(*) :owner;

drop function large_allowed_clause;
drop table large_chunk;
select pgcasbin.drop_model('large');
