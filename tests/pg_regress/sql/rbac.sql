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
$$, model => 'rbac');

-- Rule management follows Casbin's API; each call reports whether anything changed.
select rbac.add_policy(array['reader', 'data', 'read'], model => 'rbac');
select rbac.add_policy(array['reader', 'data', 'read'], model => 'rbac');
select rbac.add_policies(array[
  array['writer', 'data', 'write'],
  array['admin', 'data', 'delete']], model => 'rbac');
select rbac.add_roles(array[
  array['alice', 'reader'],
  array['alice', 'writer'],
  array['bob', 'reader'],
  array['cathy', 'admin']], model => 'rbac');
select rbac.remove_policy(array['nobody', 'data', 'read'], model => 'rbac');

-- List and filter rules and role links with SQL.
select p from rbac.get_policy('p', model => 'rbac') p where p->>'obj' = 'data' and p->>'act' <> 'delete';
select r from rbac.get_role('g', model => 'rbac') r where r->>'member' = 'alice';

-- The requests from Casbin's documentation.
select r, rbac.enforce(r, 'rbac')
from (values (array['alice', 'data', 'read']),
             (array['alice', 'data', 'write']),
             (array['alice', 'data', 'delete']),
             (array['bob', 'data', 'write'])) v(r);

-- Rules that apply to alice through her roles.
select p from rbac.get_policy('p', 'rbac') p where rbac.has_link('alice', p->>'sub', model => 'rbac');

-- "The most relevant rows alice may write", restricted to two datasets (v stands in for a
-- vector embedding).
create table vec (datasource_id text, dataset_id text, v float8);
insert into vec values ('data', 'ds1', 0.1), ('data', 'ds2', 0.2), ('logs', 'ds1', 0.3), ('data', 'ds3', 0.4);
explain (costs off)
select datasource_id, dataset_id from vec
where rbac.enforce(array['alice', vec.datasource_id, 'write'], 'rbac')
  and vec.dataset_id = any(array['ds1', 'ds2'])
order by abs(vec.v - 0.15)
limit 50;
select datasource_id, dataset_id from vec
where rbac.enforce(array['alice', vec.datasource_id, 'write'], 'rbac')
  and vec.dataset_id = any(array['ds1', 'ds2'])
order by abs(vec.v - 0.15)
limit 50;
drop table vec;

-- Casbin adapters write to the model's partition directly; the role closure follows.
insert into rbac.rule_rbac (ptype, v0, v1) values ('g', 'dave', 'cathy');
select rbac.enforce(array['dave', 'data', 'delete'], 'rbac');
select member, role, depth from rbac.role_closure where model = 'rbac' order by 1, 2;

-- update / remove_filtered / has.
select rbac.update_policy(array['writer', 'data', 'write'], array['writer', 'data', 'append'], model => 'rbac');
select rbac.enforce(array['alice', 'data', 'append'], 'rbac');
select rbac.remove_filtered_role(0, array['alice'], model => 'rbac');
select rbac.has_role(array['alice', 'reader'], model => 'rbac');
select rbac.enforce(array['alice', 'data', 'read'], 'rbac');

-- Enforcing needs no privileges on the rule tables; reading rules does.
create role rbac_regress_user;
set role rbac_regress_user;
select rbac.enforce(array['dave', 'data', 'delete'], 'rbac');
select count(*) from rbac.get_policy('p', 'rbac');
reset role;
drop role rbac_regress_user;

select rbac.drop_model('rbac');
