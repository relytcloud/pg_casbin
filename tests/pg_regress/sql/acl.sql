-- Plain access control list: a user may act on an object only if a rule says so.
select casbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
$$, 'acl');

select casbin.add_policies(array[
  array['alice', 'data1', 'read'],
  array['bob', 'data2', 'write']], model => 'acl');

-- Point checks.
select casbin.enforce(array['alice', 'data1', 'read'], 'acl');
select casbin.enforce(array['alice', 'data1', 'write'], 'acl');
select casbin.enforce(array['bob', 'data2', 'write'], 'acl');

-- A NULL request field is denied.
select casbin.enforce(array['alice', null, 'read'], 'acl');

-- Rules are JSON objects keyed by field name; filter them with plain SQL.
select p from casbin.get_policy('p', 'acl') p;
select p->>'obj' as obj from casbin.get_policy('p', 'acl') p where p->>'sub' = 'alice';

-- The compiled form is readable for debugging.
select compiled ->> 'check' from casbin.model where name = 'acl';

select casbin.drop_model('acl');
