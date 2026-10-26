-- Role-based access control: users inherit permissions through (nested) roles.
select rbac.create_model($$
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
$$, 'rbac');

select * from rbac.load_policy($$
p, reader, data, read
p, writer, data, write
p, admin, data, delete
g, alice, reader
g, alice, writer
g, bob, reader
g, cathy, admin
$$, 'rbac');

-- The requests from Casbin's documentation.
select r, rbac.enforce(r, 'rbac')
from (values (array['alice', 'data', 'read']),
             (array['alice', 'data', 'write']),
             (array['alice', 'data', 'delete']),
             (array['bob', 'data', 'write'])) v(r);

-- Who may read data? Includes the roles themselves.
select * from rbac.enforce_set(array[null, 'data', 'read'], 'rbac') order by 1;

-- A user and every role it reaches.
select rbac.principals('alice', model => 'rbac');

-- Casbin adapters write to the model's partition directly; the role closure follows.
insert into rbac.rule_rbac (ptype, v0, v1) values ('g', 'dave', 'cathy');
select rbac.enforce(array['dave', 'data', 'delete'], 'rbac');
select member, role, depth from rbac.role_closure where model = 'rbac' order by 1, 2;

-- Callers need no privileges on the rule tables.
create role rbac_regress_user;
set role rbac_regress_user;
select has_table_privilege('rbac.rule', 'select');
select rbac.enforce(array['dave', 'data', 'delete'], 'rbac');
reset role;
drop role rbac_regress_user;

-- 'replace' removes rules missing from the new policy; dry_run only reports.
select * from rbac.load_policy($$
p, reader, data, read
g, bob, reader
$$, 'rbac', mode => 'replace', dry_run => true);
select count(*) from rbac.rule where model = 'rbac';

select rbac.drop_model('rbac');
