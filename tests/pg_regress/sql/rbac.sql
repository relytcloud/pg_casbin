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

-- Each rule type is a table with a column per field; its fields are its primary key.
\d pgcasbin.rule_rbac__p
\d pgcasbin.rule_rbac__g
insert into pgcasbin.rule_rbac__p (sub, obj, act) values
  ('reader', 'data', 'read'),
  ('writer', 'data', 'write'),
  ('admin', 'data', 'delete');
insert into pgcasbin.rule_rbac__p (sub, obj, act) values ('reader', 'data', 'read');
insert into pgcasbin.rule_rbac__p (sub, obj, act) values ('reader', 'data', 'read') on conflict do nothing;
insert into pgcasbin.rule_rbac__g (member, role) values
  ('alice', 'reader'),
  ('alice', 'writer'),
  ('bob', 'reader'),
  ('cathy', 'admin');

-- List and filter rules and role links with SQL.
select sub, obj, act from pgcasbin.rule_rbac__p where obj = 'data' and act <> 'delete' order by id;
select member, role from pgcasbin.rule_rbac__g where member = 'alice' order by id;
-- The model's rules in Casbin's SQL adapter layout, read-only.
select ptype, v0, v1, v2, v3, v4, v5 from pgcasbin.rule_rbac order by id;

-- Calls that cannot be inlined into the query run per row, with a NOTICE saying why.
set client_min_messages = notice;

-- The requests from Casbin's documentation; requests from a column are inlined, so no NOTICE.
select r, pgcasbin.enforce(r, 'rbac')
from (values (array['alice', 'data', 'read']),
             (array['alice', 'data', 'write']),
             (array['alice', 'data', 'delete']),
             (array['bob', 'data', 'write'])) v(r);

-- A model chosen at run time cannot be inlined.
select pgcasbin.enforce(array['alice', obj, 'read'], 'rb' || 'ac') from (values ('data')) v(obj);
reset client_min_messages;

-- Rules that apply to alice through her roles.
select sub, obj, act from pgcasbin.rule_rbac__p p where pgcasbin.has_link('alice', p.sub, model => 'rbac') order by id;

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
set client_min_messages = debug1;
select datasource_id, dataset_id from vec
where pgcasbin.enforce(array['alice', vec.datasource_id, 'write'], 'rbac')
  and vec.dataset_id = any(array['ds1', 'ds2'])
order by abs(vec.v - 0.15)
limit 50;
reset client_min_messages;
drop table vec;
reset client_min_messages;

-- The role closure follows changes to the rule tables.
insert into pgcasbin.rule_rbac__g (member, role) values ('dave', 'cathy');
select pgcasbin.enforce(array['dave', 'data', 'delete'], 'rbac');
select member, role, depth from pgcasbin._role_closure_rbac__g order by 1, 2;

update pgcasbin.rule_rbac__p set act = 'append' where (sub, obj, act) = ('writer', 'data', 'write');
select pgcasbin.enforce(array['alice', 'data', 'append'], 'rbac');
delete from pgcasbin.rule_rbac__g where member = 'alice';
select pgcasbin.enforce(array['alice', 'data', 'read'], 'rbac');

-- Enforcing needs no privileges on the rule tables; reading rules does.
create role casbin_regress_user;
set role casbin_regress_user;
select pgcasbin.enforce(array['dave', 'data', 'delete'], 'rbac');
select count(*) from pgcasbin.rule_rbac__p;
reset role;
drop role casbin_regress_user;

select pgcasbin.drop_model('rbac');
