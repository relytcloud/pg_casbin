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
select pgcasbin.refresh_model('roles');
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
