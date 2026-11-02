-- Role-based access control: users inherit permissions through (nested) roles.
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
$$, model => 'rbac');

-- Rule management follows Casbin's API; each call reports whether anything changed.
select pgcasbin.add_policy(array['reader', 'data', 'read'], model => 'rbac');
select pgcasbin.add_policy(array['reader', 'data', 'read'], model => 'rbac');
select pgcasbin.add_policies(array[
  array['writer', 'data', 'write'],
  array['admin', 'data', 'delete']], model => 'rbac');
select pgcasbin.add_roles(array[
  array['alice', 'reader'],
  array['alice', 'writer'],
  array['bob', 'reader'],
  array['cathy', 'admin']], model => 'rbac');
select pgcasbin.remove_policy(array['nobody', 'data', 'read'], model => 'rbac');

-- List and filter rules and role links with SQL.
select p from pgcasbin.get_policy('p', model => 'rbac') p where p->>'obj' = 'data' and p->>'act' <> 'delete';
select r from pgcasbin.get_role('g', model => 'rbac') r where r->>'member' = 'alice';

-- Calls that cannot be inlined into the query run per row, with a NOTICE saying why.
set client_min_messages = notice;

-- The requests from Casbin's documentation; requests from a column are inlined, so no NOTICE.
select r, pgcasbin.enforce(r, 'rbac')
from (values (array['alice', 'data', 'read']),
             (array['alice', 'data', 'write']),
             (array['alice', 'data', 'delete']),
             (array['bob', 'data', 'write'])) v(r);

-- A model chosen at run time cannot be inlined.
select pgcasbin.enforce(array['alice', 'data', 'read'], 'rb' || 'ac');
reset client_min_messages;

-- Rules that apply to alice through her roles.
select p from pgcasbin.get_policy('p', 'rbac') p where pgcasbin.has_link('alice', p->>'sub', model => 'rbac');

-- "The most relevant rows alice may write", restricted to two datasets (v stands in for a
-- vector embedding). ARRAY[...] with a column is inlined as a join, so no NOTICE.
set client_min_messages = notice;
create table vec (datasource_id text, dataset_id text, v float8);
insert into vec values ('data', 'ds1', 0.1), ('data', 'ds2', 0.2), ('logs', 'ds1', 0.3), ('data', 'ds3', 0.4);
explain (costs off)
select datasource_id, dataset_id from vec
where pgcasbin.enforce(array['alice', vec.datasource_id, 'write'], 'rbac')
  and vec.dataset_id = any(array['ds1', 'ds2'])
order by abs(vec.v - 0.15)
limit 50;
select datasource_id, dataset_id from vec
where pgcasbin.enforce(array['alice', vec.datasource_id, 'write'], 'rbac')
  and vec.dataset_id = any(array['ds1', 'ds2'])
order by abs(vec.v - 0.15)
limit 50;
drop table vec;
reset client_min_messages;

-- Casbin adapters write to the model's partition directly; the role closure follows.
insert into pgcasbin.rule_rbac (ptype, v0, v1) values ('g', 'dave', 'cathy');
select pgcasbin.enforce(array['dave', 'data', 'delete'], 'rbac');
select member, role, depth from pgcasbin.role_closure where model = 'rbac' order by 1, 2;

-- update / remove_filtered / has.
select pgcasbin.update_policy(array['writer', 'data', 'write'], array['writer', 'data', 'append'], model => 'rbac');
select pgcasbin.enforce(array['alice', 'data', 'append'], 'rbac');
select pgcasbin.remove_filtered_role(0, array['alice'], model => 'rbac');
select pgcasbin.has_role(array['alice', 'reader'], model => 'rbac');
select pgcasbin.enforce(array['alice', 'data', 'read'], 'rbac');

-- Enforcing needs no privileges on the rule tables; reading rules does.
create role casbin_regress_user;
set role casbin_regress_user;
select pgcasbin.enforce(array['dave', 'data', 'delete'], 'rbac');
select count(*) from pgcasbin.get_policy('p', 'rbac');
reset role;
drop role casbin_regress_user;

select pgcasbin.drop_model('rbac');
