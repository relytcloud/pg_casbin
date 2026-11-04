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

select pgcasbin.add_policies(array[
  array['alice', 'data1', 'read'],
  array['bob', 'data2', 'write']], model => 'acl');

-- Point checks.
select pgcasbin.enforce(array['alice', 'data1', 'read'], 'acl');
select pgcasbin.enforce(array['alice', 'data1', 'write'], 'acl');
select pgcasbin.enforce(array['bob', 'data2', 'write'], 'acl');

-- A NULL request field is denied.
select pgcasbin.enforce(array['alice', null, 'read'], 'acl');

-- Rules are JSON objects keyed by field name; filter them with plain SQL.
select p from pgcasbin.get_policy('p', 'acl') p;
select p->>'obj' as obj from pgcasbin.get_policy('p', 'acl') p where p->>'sub' = 'alice';

-- The query an inlined call becomes is logged at DEBUG1.
set client_min_messages = debug1;
select pgcasbin.enforce(array['alice', 'data1', 'read'], 'acl');
reset client_min_messages;

select pgcasbin.drop_model('acl');
