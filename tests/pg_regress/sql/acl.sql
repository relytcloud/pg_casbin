-- Plain access control list: a user may act on an object only if a rule says so.
select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
$$, 'acl');

insert into pgcasbin.rule_acl__p (sub, obj, act) values
  ('alice', 'data1', 'read'),
  ('bob', 'data2', 'write');

-- Point checks.
select pgcasbin.enforce(array['alice', 'data1', 'read'], 'acl');
select pgcasbin.enforce(array['alice', 'data1', 'write'], 'acl');
select pgcasbin.enforce(array['bob', 'data2', 'write'], 'acl');

-- A NULL request field is denied.
select pgcasbin.enforce(array['alice', null, 'read'], 'acl');

-- Rules are rows; filter them with plain SQL.
select sub, obj, act from pgcasbin.rule_acl__p order by id;
select obj from pgcasbin.rule_acl__p where sub = 'alice';

-- The query an inlined call becomes is logged at DEBUG1.
set client_min_messages = debug1;
select pgcasbin.enforce(array['alice', obj, 'read'], 'acl') from (values ('data1')) v(obj);
reset client_min_messages;

select pgcasbin.drop_model('acl');
