-- pgcasbin_reader reads rules, pgcasbin_writer writes them and pgcasbin_admin manages models.
create role casbin_regress_app;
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
$$, 'roles');
insert into pgcasbin.rule_roles__p (sub, obj, act) values ('reader', 'data', 'read');

set role casbin_regress_app;
select pgcasbin.enforce(array['alice', 'data', 'read'], 'roles');
select count(*) from pgcasbin.rule_roles__p;
reset role;

grant pgcasbin_reader to casbin_regress_app;
set role casbin_regress_app;
select count(*) from pgcasbin.rule_roles__p;
select ptype, v0, v1, v2 from pgcasbin.rule_roles order by id;
select model, ptype, v0 from pgcasbin.rule where model = 'roles' order by id;
select pgcasbin.has_link('alice', 'reader', model => 'roles');
insert into pgcasbin.rule_roles__g (member, role) values ('alice', 'reader');
reset role;

grant pgcasbin_writer to casbin_regress_app;
set role casbin_regress_app;
insert into pgcasbin.rule_roles__g (member, role) values ('alice', 'reader');
select pgcasbin.has_link('alice', 'reader', model => 'roles');
select pgcasbin.enforce(array['alice', 'data', 'read'], 'roles');
update pgcasbin.rule_roles__p set act = 'write' where sub = 'reader';
delete from pgcasbin.rule_roles__p where act = 'write';
truncate pgcasbin.rule_roles__p;
-- Derived tables are written by the rule tables' triggers only.
delete from pgcasbin._role_closure_roles__g;
select pgcasbin.drop_model('roles');
reset role;

grant pgcasbin_admin to casbin_regress_app;
set role casbin_regress_app;
-- pgcasbin_admin owns the rule tables: its members alter them as their own.
alter table pgcasbin.rule_roles__p add column writer text;
create index rule_roles__p_writer on pgcasbin.rule_roles__p (lower(writer)) where writer <> '';
insert into pgcasbin.rule_roles__p (sub, obj, act, writer) values ('reader', 'data', 'read', 'App');
select pgcasbin.enforce(array['alice', 'data', 'read'], 'roles');
-- pgcasbin_owner owns what only pg_casbin writes.
update pgcasbin.model set conf = '' where name = 'roles';
delete from pgcasbin._role_closure_roles__g;
create index on pgcasbin._role_closure_roles__g (depth);
reset role;
select c.relname, c.relowner::regrole as owner
from pg_class c
where c.relnamespace = 'pgcasbin'::regnamespace and c.relkind in ('r', 'v')
  and (c.relname like '%roles%' or c.relname in ('model', 'rule')) order by 1;
set role casbin_regress_app;
-- refresh_model keeps what users added.
select pgcasbin.refresh_model('roles');
select indexrelid::regclass from pg_index
where indrelid = 'pgcasbin.rule_roles__p'::regclass and not indisprimary order by 1::text;
select pgcasbin.drop_model('roles');
select pgcasbin.create_model($$
[request_definition]
r = sub, obj
[policy_definition]
p = sub, obj
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj
$$, 'roles');
-- A re-created model's tables are granted again.
insert into pgcasbin.rule_roles__p (sub, obj) values ('alice', 'data');
select pgcasbin.enforce(array['alice', 'data'], 'roles');
select pgcasbin.drop_model('roles');
reset role;

select r.rolname as role, m.rolname as member
from pg_auth_members a join pg_roles r on r.oid = a.roleid join pg_roles m on m.oid = a.member
where r.rolname like 'pgcasbin\_%' and m.rolname like 'pgcasbin\_%' order by 1;
drop role casbin_regress_app;
