-- Extra columns of rule tables, declared in comment lines that Casbin skips: metadata and the
-- writer a rule belongs to, which constraints and row-level security can refer to.
set max_parallel_workers_per_gather = 0;

select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
#[pg_casbin.extra_columns] product text not null, statement_id text, created_at timestamptz not null default now()
[role_definition]
g = _, _
g2 = _, _
#[pg_casbin.extra_columns] product text not null, statement_id text
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act
$$, 'meta');
\d pgcasbin.rule_meta__p
\d pgcasbin.rule_meta__g2

-- The same model without extra columns.
select pgcasbin.create_model(regexp_replace(conf, '#\[pg_casbin\.extra_columns\][^\n]*\n', '', 'g'), 'plain2')
from pgcasbin.model where name = 'meta';

insert into pgcasbin.rule_meta__p (sub, obj, act, product, statement_id) values
  ('editors', 'folder1', 'write', 'drive', 'st1'),
  ('readers', 'folder1', 'read', 'drive', 'st2');
insert into pgcasbin.rule_meta__g (member, role) values ('alice', 'editors'), ('bob', 'readers');
insert into pgcasbin.rule_meta__g2 (member, role, product, statement_id) values
  ('doc1', 'folder1', 'drive', 'st1'),
  ('doc2', 'folder1', 'kdrive', null);
insert into pgcasbin.rule_meta__g2 (member, role, product) values ('doc1', 'folder1', 'other');
insert into pgcasbin.rule_meta__g2 (member, role, product) values ('doc1', 'folder1', 'other') on conflict do nothing;
insert into pgcasbin.rule_meta__p (sub, obj, act) values ('x', 'y', 'z');
insert into pgcasbin.rule_plain2__p (sub, obj, act) select sub, obj, act from pgcasbin.rule_meta__p;
insert into pgcasbin.rule_plain2__g (member, role) select member, role from pgcasbin.rule_meta__g;
insert into pgcasbin.rule_plain2__g2 (member, role) select member, role from pgcasbin.rule_meta__g2;

-- Extra columns do not change answers or plans.
create table doc (id text primary key);
insert into doc values ('doc1'), ('doc2'), ('doc3');
analyze doc;
select u, a, array(select d.id from doc d where pgcasbin.enforce(array[u, d.id, a], 'meta') order by 1) as meta,
       array(select d.id from doc d where pgcasbin.enforce(array[u, d.id, a], 'plain2') order by 1) as plain
from (values ('alice'), ('bob')) u(u), (values ('read'), ('write')) a(a)
order by 1, 2;
set client_min_messages = debug1;
explain (costs off) select d.id from doc d where pgcasbin.enforce(array['alice', d.id, 'write'], 'meta');
reset client_min_messages;
set client_min_messages = debug1;
explain (costs off) select d.id from doc d where pgcasbin.enforce(array['alice', d.id, 'write'], 'plain2');
reset client_min_messages;

-- Rules found and removed by their extra columns, across rule types.
select ptype, v0, v1 from pgcasbin.rule_meta where (ptype, id) in (
  select 'p', id from pgcasbin.rule_meta__p where statement_id = 'st1'
  union all select 'g2', id from pgcasbin.rule_meta__g2 where statement_id = 'st1')
order by id;
with p as (delete from pgcasbin.rule_meta__p where statement_id = 'st1' returning 1),
     g2 as (delete from pgcasbin.rule_meta__g2 where statement_id = 'st1' returning 1)
select (select count(*) from p) as p, (select count(*) from g2) as g2;
select pgcasbin.has_link('doc1', 'folder1', gtype => 'g2', model => 'meta'),
       pgcasbin.has_link('doc2', 'folder1', gtype => 'g2', model => 'meta');

-- A writer restricted to the g2 links of its product by row-level security.
create role meta_writer;
grant select, insert, delete on pgcasbin.rule_meta__g2 to meta_writer;
alter table pgcasbin.rule_meta__g2 enable row level security;
create policy own_product on pgcasbin.rule_meta__g2 to meta_writer
  using (product = 'kdrive') with check (product = 'kdrive');
set role meta_writer;
insert into pgcasbin.rule_meta__g2 (member, role, product) values ('doc3', 'folder1', 'kdrive');
insert into pgcasbin.rule_meta__g2 (member, role, product) values ('doc4', 'folder1', 'drive');
insert into pgcasbin.rule_meta__p (sub, obj, act, product) values ('bob', 'doc4', 'read', 'kdrive');
delete from pgcasbin.rule_meta__g2 where member = 'doc2';
delete from pgcasbin.rule_meta__g2 where product = 'drive';
reset role;
-- The rejected writes left the closure as the rules are.
select member, role, depth from pgcasbin._role_closure_meta__g2 where depth > 0 order by 1, 2;

-- Rules written in the same transaction as the application's own rows: checks see them before
-- commit, and a rollback takes both back.
create table share (doc text, folder text);
begin;
insert into share values ('doc5', 'folder1');
insert into pgcasbin.rule_meta__g2 (member, role, product) values ('doc5', 'folder1', 'drive');
select pgcasbin.enforce(array['bob', 'doc5', 'read'], 'meta');
rollback;
select count(*) from share;
select pgcasbin.enforce(array['bob', 'doc5', 'read'], 'meta');

drop table share;
drop table doc;
drop owned by meta_writer;
drop role meta_writer;
select pgcasbin.drop_model('meta');
select pgcasbin.drop_model('plain2');
