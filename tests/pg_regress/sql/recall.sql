-- Recall over the chunks of the documents a user may read, as a retrieval service filters them:
-- two checks per chunk, grants (p) and boundaries (p2), both decided by priority. Grants name a
-- document, every document (doc:*) or, through the request's parent, the dataset.
--  * few is granted 20 documents one by one through a group, 100 of the 10000 chunks of d1;
--  * owner every document by a wildcard, and boundary is an owner whose boundary denies 50;
--  * project the dataset; nobody nothing;
--  * mixed 20 documents, but for one that a rule denies by name and ten by a pattern.
-- The chunks are wide and the checked object is a column that an index has after the dataset.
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
$$, 'recall', role_domain_wildcard => '*');

insert into pgcasbin.rule_recall__p (sub, tenant, obj, act, eft, priority)
  select 'policy:owner', '*', 'doc:*', 'doc:read', 'allow', '21' union all
  select 'policy:member', '*', 'project:*', 'project:read', 'allow', '201' union all
  select 'policy:group.few', 't1', 'doc:t1:doc' || i, 'doc:read', 'allow', '201'
  from generate_series(1001, 1020) i union all
  select 'policy:user.project', 't1', 'project:t1:d1', 'doc:read', 'allow', '201' union all
  select 'policy:user.mixed', 't1', 'doc:t1:doc' || i, 'doc:read', 'allow', '201'
  from generate_series(1001, 1020) i union all
  select 'policy:user.mixed', 't1', o, 'doc:read', 'deny', '100'
  from unnest(array['doc:t1:doc1001', 'doc:t1:doc101*']) o union all
  select 'policy:user.o' || u, 't1', 'doc:t1:doc' || (u * 7 + j * 13) % 2000, 'doc:read', 'allow', '201'
  from generate_series(1, 200) u, generate_series(1, 20) j union all
  select 'policy:user.x' || t, 'x' || t, 'doc:x' || t || ':doc1', 'doc:read', 'allow', '101'
  from generate_series(1, 300) t;
insert into pgcasbin.rule_recall__p2 (sub, tenant, obj, act, eft, priority)
  select '*', '*', '*', '*', 'allow', '1999999' union all
  select 'boundary:b50', 't1', 'doc:t1:doc' || i, 'doc:read', 'deny', '24'
  from generate_series(1, 50) i union all
  select 'boundary:x' || t, 'x' || t, 'project:*', 'project:create', 'deny', '24'
  from generate_series(1, 50) t;
insert into pgcasbin.rule_recall__g3 (member, role, dom) values
  ('doc:read', 'pkg:doc_read', '*'), ('project:read', 'pkg:project_read', '*');
insert into pgcasbin.rule_recall__g (member, role, dom)
  select 'group:' || r, 'policy:' || r, t
  from unnest(array['owner', 'member']) r,
    (select 't1' union all select 'x' || t from generate_series(1, 300) t) t(t)
  union all
  select 'user:x' || t, r, 'x' || t
  from generate_series(1, 300) t, lateral unnest(array['group:owner', 'policy:user.x' || t]) r
  union all
  select 'user:' || u, 'group:member', 't1'
  from unnest(array['few', 'owner', 'project', 'boundary', 'nobody', 'mixed']) u
  union all
  select 'user:o' || u, r, 't1'
  from generate_series(1, 200) u, lateral unnest(array['group:member', 'policy:user.o' || u]) r
  union all
  values ('user:few', 'group:few', 't1'),
    ('group:few', 'policy:group.few', 't1'),
    ('user:project', 'policy:user.project', 't1'),
    ('user:mixed', 'policy:user.mixed', 't1'),
    ('user:owner', 'group:owner', 't1'),
    ('user:boundary', 'group:owner', 't1'),
    ('user:boundary', 'boundary:b50', 't1');

-- 5 chunks per document of dataset d1, and as many chunks of other datasets. A few have no body.
create table chunk (id int primary key, dataset text not null, key text not null, score float8,
  body text);
insert into chunk
select i, case when i <= 10000 then 'd1' else 'd' || i % 10 + 2 end,
  'doc:t1:doc' || i % 2000 + case when i <= 10000 then 0 else 2000 end,
  (i * 7919 % 10007) / 10007.0, case when i % 1000 <> 2 then repeat('x', 300) end
from generate_series(1, 20000) i;
create index chunk_dataset on chunk (dataset);
create index chunk_dataset_key on chunk (dataset, key);

vacuum analyze chunk;
analyze pgcasbin.rule_recall__p, pgcasbin.rule_recall__p2, pgcasbin.rule_recall__g, pgcasbin.rule_recall__g3;
analyze pgcasbin._role_closure_recall__g, pgcasbin._role_closure_recall__g2, pgcasbin._role_closure_recall__g3;

-- The first 5 chunks of d1 that `sub` may read, in the order of `ranking`, with both checks of
-- model `model`, an SQL expression: one that is no constant makes the checks run per row.
create function recall_query(sub text, ranking text, model text default $$'recall'$$) returns text
language sql as $$
  select format($q$select id from chunk
where dataset = 'd1' and body is not null
  and pgcasbin.enforce(array[%1$L, 't1', key, 'doc:read', 'project:t1:d1'], %3$s)
  and pgcasbin.enforce(array[%1$L, 't1', key, 'doc:read', 'project:t1:d1'], %3$s, '2')
order by %2$s limit 5$q$, sub, ranking, model)
$$;

create function recall_ids(query text) returns int[] language plpgsql as $$
declare ids int[];
begin
  execute format('select array_agg(id) from (%s) top', query) into ids;
  return ids;
end $$;

-- How often `query` scans chunk, and the rows a scan returns each time.
create function recall_chunk_scans(query text) returns setof text language plpgsql as $$
declare
  line text;
  actual text[];
begin
  for line in execute 'explain (analyze, costs off, timing off, summary off, buffers off) ' || query loop
    if line ~ ' on chunk' then
      actual := regexp_match(line, 'actual rows=([0-9.]+) loops=(\d+)');
      return next regexp_replace(regexp_replace(line, '^[ >-]*', ''), 'actual .*\)$',
        format('rows=%s loops=%s)', round(actual[1]::numeric), actual[2]));
    end if;
  end loop;
end $$;

-- Ranked by an expression that no index orders, as an exact vector search ranks by similarity.
select recall_query('user:few', '1 - score desc') as by_similarity \gset
set client_min_messages = debug1;
explain (costs off) :by_similarity;
reset client_min_messages;

-- The chunks read for a user granted 20 documents, and for one granted all by a wildcard.
select recall_chunk_scans(recall_query('user:few', '1 - score desc'));
select recall_chunk_scans(recall_query('user:owner', '1 - score desc'));

-- The query vector may be a CTE of the query, which the scan of its keys does not read.
select recall_chunk_scans('with query_vector as (select score from chunk limit 1) '
  || recall_query('user:few', '1 - abs(score - (select score from query_vector)) desc'));

-- Ranked by a column that an index orders: the scan stops at the limit, or for a user granted
-- few documents, none among the first rows, their chunks are fetched by key.
select recall_query('user:few', 'id') as by_id \gset
-- Run once before, so that no catalog cache grows while its messages are shown.
explain (costs off) :by_id \g /dev/null
set client_min_messages = debug1;
explain (costs off) :by_id;
reset client_min_messages;
select recall_chunk_scans(recall_query('user:few', 'id'));
select recall_chunk_scans(recall_query('user:owner', 'id'));

-- The same chunks as the checks run per row return.
set client_min_messages = warning;
select sub, ranking, recall_ids(recall_query(sub, ranking)) as ids,
  recall_ids(recall_query(sub, ranking)) is not distinct from
    recall_ids(recall_query(sub, ranking, $$'rec' || 'all'$$)) as same_as_per_row
from unnest(array['user:few', 'user:owner', 'user:project', 'user:boundary', 'user:nobody',
    'user:mixed']) sub,
  unnest(array['1 - score desc', 'id']) ranking
order by ranking, sub;
reset client_min_messages;

drop function recall_query, recall_ids, recall_chunk_scans;
drop table chunk;
select pgcasbin.drop_model('recall');
