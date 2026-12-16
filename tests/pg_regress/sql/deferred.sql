-- pgcasbin.defer_maintenance: role closures follow rule changes when the transaction commits.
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
$$, 'deferred');
insert into pgcasbin.rule_deferred__p (sub, obj, act) values ('reader', 'data', 'read');
-- Whether the closure is what a rebuild computes, and who of `subjects` may read.
create function deferred_state(variadic subjects text[], out closure_ok bool, out readers text)
language plpgsql as $$
declare
  maintained text;
begin
  select string_agg(c::text, ',' order by c::text) into maintained from pgcasbin._role_closure_deferred__g c;
  perform pgcasbin.refresh_model('deferred');
  closure_ok := maintained is not distinct from
    (select string_agg(c::text, ',' order by c::text) from pgcasbin._role_closure_deferred__g c);
  select coalesce(string_agg(s, ' ' order by s), '') into readers from unnest(subjects) s
    where pgcasbin.enforce(array[s, 'data', 'read'], 'deferred');
end $$;
set client_min_messages = warning;

set pgcasbin.defer_maintenance = on;
-- As with a deferred constraint, the transaction's own checks read the links as they were.
begin;
insert into pgcasbin.rule_deferred__g (member, role) values ('alice', 'reader');
select pgcasbin.enforce(array['alice', 'data', 'read'], 'deferred');
commit;
select * from deferred_state('alice');
-- A statement outside a transaction block commits by itself.
insert into pgcasbin.rule_deferred__g (member, role) values ('bob', 'alice');
select * from deferred_state('alice', 'bob');

-- Changes that cancel out, and a savepoint rolled back.
begin;
insert into pgcasbin.rule_deferred__g (member, role) values ('carol', 'reader');
delete from pgcasbin.rule_deferred__g where member = 'carol';
update pgcasbin.rule_deferred__g set role = 'writer' where member = 'alice';
update pgcasbin.rule_deferred__g set role = 'reader' where member = 'alice';
insert into pgcasbin.rule_deferred__g (member, role) values ('carol', 'bob');
savepoint before_dave;
insert into pgcasbin.rule_deferred__g (member, role) values ('dave', 'reader');
delete from pgcasbin.rule_deferred__g where member = 'alice';
rollback to before_dave;
insert into pgcasbin.rule_deferred__g (member, role) values ('erin', 'carol');
commit;
select * from deferred_state('alice', 'bob', 'carol', 'dave', 'erin');

-- A transaction rolled back leaves nothing for the next one.
begin;
insert into pgcasbin.rule_deferred__g (member, role) values ('dave', 'reader');
rollback;
insert into pgcasbin.rule_deferred__g (member, role) values ('frank', 'erin');
select * from deferred_state('dave', 'frank');

-- Turned off in a transaction with deferred changes, it stays on until the commit.
reset pgcasbin.defer_maintenance;
begin;
set local pgcasbin.defer_maintenance = on;
insert into pgcasbin.rule_deferred__g (member, role) values ('grace', 'reader');
set local pgcasbin.defer_maintenance = off;
insert into pgcasbin.rule_deferred__g (member, role) values ('heidi', 'grace');
select pgcasbin.enforce(array['heidi', 'data', 'read'], 'deferred');
commit;
select * from deferred_state('grace', 'heidi');
-- Off, closures follow each statement.
begin;
insert into pgcasbin.rule_deferred__g (member, role) values ('ivan', 'reader');
select pgcasbin.enforce(array['ivan', 'data', 'read'], 'deferred');
rollback;

-- TRUNCATE, and the values of policy rules.
set pgcasbin.defer_maintenance = on;
begin;
insert into pgcasbin.rule_deferred__p (sub, obj, act) values ('judy', 'data', 'read');
truncate pgcasbin.rule_deferred__g;
insert into pgcasbin.rule_deferred__g (member, role) values ('alice', 'reader');
commit;
select * from deferred_state('alice', 'bob', 'judy');
begin;
delete from pgcasbin.rule_deferred__p where sub = 'judy';
commit;
select * from deferred_state('alice', 'judy');

-- More changed rows than pgcasbin.deferred_rows_limit: the closure is rebuilt, which rewrites the
-- rows an update leaves alone.
set pgcasbin.deferred_rows_limit = 3;
select xmin::text as alice_xmin from pgcasbin._role_closure_deferred__g where (member, role) = ('alice', 'reader') \gset
begin;
insert into pgcasbin.rule_deferred__g (member, role) values ('mallory', 'reader'), ('u1', 'alice');
delete from pgcasbin.rule_deferred__g where member = 'mallory';
commit;
select xmin::text <> :'alice_xmin' as rebuilt from pgcasbin._role_closure_deferred__g where (member, role) = ('alice', 'reader');
select * from deferred_state('mallory', 'u1');
select xmin::text as alice_xmin from pgcasbin._role_closure_deferred__g where (member, role) = ('alice', 'reader') \gset
begin;
insert into pgcasbin.rule_deferred__g (member, role) values ('mallory', 'reader'), ('u2', 'alice');
delete from pgcasbin.rule_deferred__g where member in ('mallory', 'u1');
commit;
select xmin::text <> :'alice_xmin' as rebuilt from pgcasbin._role_closure_deferred__g where (member, role) = ('alice', 'reader');
select * from deferred_state('mallory', 'u1', 'u2');
-- 0 always rebuilds.
set pgcasbin.deferred_rows_limit = 0;
select xmin::text as alice_xmin from pgcasbin._role_closure_deferred__g where (member, role) = ('alice', 'reader') \gset
insert into pgcasbin.rule_deferred__g (member, role) values ('u3', 'alice');
select xmin::text <> :'alice_xmin' as rebuilt from pgcasbin._role_closure_deferred__g where (member, role) = ('alice', 'reader');
select * from deferred_state('u2', 'u3');
reset pgcasbin.deferred_rows_limit;

-- A model dropped with deferred changes has nothing left to maintain.
begin;
insert into pgcasbin.rule_deferred__g (member, role) values ('niaj', 'reader');
select pgcasbin.drop_model('deferred');
commit;
drop function deferred_state;

-- A cycle in a tree is found when its closure is updated: at commit.
select pgcasbin.create_model($$
[request_definition]
r = sub, obj
[policy_definition]
p = sub, obj
[role_definition]
g = _, _
#[pg_casbin.constraints] tree
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj
$$, 'deferred_tree');
begin;
insert into pgcasbin.rule_deferred_tree__g (member, role) values ('a', 'b'), ('b', 'c');
insert into pgcasbin.rule_deferred_tree__g (member, role) values ('c', 'a');
commit;
select count(*) from pgcasbin.rule_deferred_tree__g;
begin;
insert into pgcasbin.rule_deferred_tree__g (member, role) values ('a', 'b'), ('b', 'c');
commit;
select pgcasbin.has_link('a', 'c', model => 'deferred_tree');
select pgcasbin.drop_model('deferred_tree');
reset pgcasbin.defer_maintenance;
reset client_min_messages;
