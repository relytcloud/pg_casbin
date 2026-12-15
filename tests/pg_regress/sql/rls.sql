-- pgcasbin.enforce() in row-level security policies: documents in folders (g2), users in groups
-- (g), and the subject read from a setting of the session.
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
$$, 'rls');

-- 2000 documents, 20 in each of folders f0 .. f99.
create table doc (id text primary key, folder text not null, title text);
insert into doc select 'd' || i, 'f' || i % 100, 'title ' || i from generate_series(1, 2000) i;
insert into pgcasbin.rule_rls__g2 (member, role) select id, folder from doc;
insert into pgcasbin.rule_rls__g (member, role) values ('alice', 'staff'), ('bob', 'staff');
insert into pgcasbin.rule_rls__p (sub, obj, act) values
  ('staff', 'f1', 'read'),
  ('alice', 'f2', 'read'), ('alice', 'f2', 'write'),
  ('bob', 'd7', 'read'), ('bob', 'd7', 'write');
-- Other users read 5 folders each.
insert into pgcasbin.rule_rls__p (sub, obj, act)
  select 'o' || u, 'f' || (u * 7 + j * 13) % 100, 'read'
  from generate_series(1, 500) u, generate_series(1, 5) j;
analyze doc;
analyze pgcasbin.rule_rls__p, pgcasbin.rule_rls__g, pgcasbin.rule_rls__g2;
analyze pgcasbin._role_closure_rls__g, pgcasbin._role_closure_rls__g2;

-- Reading and updating a document need the action on it; creating one, or moving one to a folder,
-- needs write on the folder.
alter table doc enable row level security;
create policy doc_read on doc for select
  using (pgcasbin.enforce(array[current_setting('app.subject', true), id, 'read'], 'rls'));
create policy doc_update on doc for update
  using (pgcasbin.enforce(array[current_setting('app.subject', true), id, 'write'], 'rls'))
  with check (pgcasbin.enforce(array[current_setting('app.subject', true), folder, 'write'], 'rls'));
create policy doc_insert on doc for insert
  with check (pgcasbin.enforce(array[current_setting('app.subject', true), folder, 'write'], 'rls'));

-- Whether a line of the plan of `query` is like `pattern`.
create function plan_has(query text, pattern text) returns bool language plpgsql as $$
declare
  plan_line text;
begin
  for plan_line in execute 'explain (costs off) ' || query loop
    if plan_line like pattern then
      return true;
    end if;
  end loop;
  return false;
end
$$;
-- Whether the plan of `query` still calls pgcasbin.enforce() per row.
create function calls_enforce(query text) returns bool language sql
  return plan_has(query, '%pgcasbin.enforce(%');
-- Whether the plan of `query` can look the documents the subject may read up by key.
create function starts_from_allowed(query text) returns bool language sql
  return plan_has(query, '%Index Cond: (id = ANY (CASE WHEN %');
-- Tells which rows it is called on, and is cheap enough to run before any other qual.
create function leak(id text) returns bool language plpgsql cost 0.0001 as $$
begin
  raise notice 'leak(%)', id;
  return true;
end
$$;

-- The application's role has no privilege on the rule tables: policies check as the extension owner.
create role rls_app;
grant select, insert, update on doc to rls_app;
set role rls_app;

-- No subject, no rows.
select count(*) from doc;

set app.subject = 'alice';
select count(*), count(*) filter (where folder = 'f1') as f1, count(*) filter (where folder = 'f2') as f2
from doc;
set app.subject = 'bob';
select count(*), count(*) filter (where folder = 'f1') as f1, count(*) filter (where folder = 'f2') as f2
from doc;
select id from doc where id in ('d1', 'd2', 'd3', 'd7') order by id;
select id from doc order by title limit 3;

-- The policies are inlined like calls in WHERE: no plan calls the function per row.
select calls_enforce($$select * from doc$$) as scan,
       calls_enforce($$select * from doc where id = 'd7'$$) as lookup,
       calls_enforce($$select id from doc order by title limit 3$$) as top_k,
       calls_enforce($$update doc set title = '' where id = 'd7'$$) as update,
       calls_enforce($$insert into doc values ('d0', 'f2', '')$$) as insert;

-- A plain SELECT looks the few documents its subject may read up by key, as with the call in
-- WHERE, and checks rows one by one for a subject who may read many. A query that looks a document
-- up by key just checks it.
select starts_from_allowed($$select * from doc$$) as scan,
       starts_from_allowed($$select id from doc order by title limit 3$$) as top_k,
       starts_from_allowed($$select * from doc where id = 'd7'$$) as lookup,
       starts_from_allowed($$select count(*) from doc$$) as aggregate;
set pgcasbin.candidate_limit = 10;
select id from doc order by title limit 3;
reset pgcasbin.candidate_limit;

-- The policy filters its table's rows, not the query's: the other side of an outer join stays.
select wanted.id, doc.id as visible
from (values ('d1'), ('d2'), ('d7')) wanted(id) left join doc using (id) order by 1;
reset app.subject;
select wanted.id, doc.id as visible
from (values ('d1'), ('d2'), ('d7')) wanted(id) left join doc using (id) order by 1;
set app.subject = 'bob';

-- A function in WHERE sees only rows the policy allows, however cheap it is.
select id from doc where id in ('d2', 'd7') and leak(id);
set pgcasbin.candidate_limit = 10;
select id from doc where id in ('d2', 'd7') and leak(id);
reset pgcasbin.candidate_limit;

-- A call in WHERE narrows what the policy allows: the documents both bob and alice may read.
select count(*) from doc where pgcasbin.enforce(array['alice', id, 'read'], 'rls');

-- A generic plan serves each subject its own rows.
set plan_cache_mode = force_generic_plan;
prepare visible as select id from doc where folder <> 'f1' order by id limit 3;
execute visible;
set app.subject = 'alice';
execute visible;
deallocate visible;
reset plan_cache_mode;

-- Updates reach only rows the subject may write, and RETURNING only rows it may read.
update doc set title = 'by alice' where id in ('d1', 'd2', 'd3', 'd7') returning id;
-- Moving a document needs write on the folder it goes to.
update doc set folder = 'f1' where id = 'd2';
-- So does creating one.
insert into doc values ('d2001', 'f2', 'new in f2');
insert into doc values ('d2002', 'f1', 'new in f1');
-- A new document is visible once linked to its folder, which the application does as a writer.
select count(*) from doc where id = 'd2001';
reset role;
insert into pgcasbin.rule_rls__g2 (member, role) values ('d2001', 'f2');
set role rls_app;
select count(*) from doc where id = 'd2001';

-- Policies see rule changes of their own transaction, and no longer once it is rolled back.
reset role;
begin;
insert into pgcasbin.rule_rls__p (sub, obj, act) values ('staff', 'f3', 'read');
delete from pgcasbin.rule_rls__g where member = 'bob';
set local role rls_app;
select count(*) from doc;
set local app.subject = 'bob';
select count(*) from doc;
rollback;
set role rls_app;
select count(*) from doc;

-- Permissive policies are alternatives: a second one, by the database role, adds its rows.
reset role;
insert into pgcasbin.rule_rls__p (sub, obj, act) values ('rls_app', 'f9', 'read');
create policy doc_read_by_role on doc for select
  using (pgcasbin.enforce(array[current_user::text, id, 'read'], 'rls'));
set role rls_app;
select count(*), count(*) filter (where folder = 'f9') as f9 from doc;
select calls_enforce($$select * from doc$$);
select id from doc where folder = 'f9' order by id limit 2;

-- The table's owner is not subject to its policies.
reset role;
select count(*) from doc;

reset app.subject;
drop function calls_enforce, starts_from_allowed, plan_has, leak;
drop table doc;
drop role rls_app;
select pgcasbin.drop_model('rls');
