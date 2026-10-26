-- Plain access control list: a user may act on an object only if a rule says so.
select rbac.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
$$, 'acl');

select * from rbac.load_policy($$
p, alice, data1, read
p, bob, data2, write
$$, 'acl');

-- Point checks.
select rbac.enforce(array['alice', 'data1', 'read'], 'acl');
select rbac.enforce(array['alice', 'data1', 'write'], 'acl');
select rbac.enforce(array['bob', 'data2', 'write'], 'acl');

-- A NULL request field is denied.
select rbac.enforce(array['alice', null, 'read'], 'acl');

-- Set form: leave one field NULL to list the values that would be allowed.
select * from rbac.enforce_set(array['alice', null, 'read'], 'acl');
select * from rbac.enforce_set(array[null, 'data2', 'write'], 'acl');

-- Rules round-trip as Casbin CSV.
select rbac.export_policy('acl');

-- The compiled form is readable for debugging.
select jsonb_pretty(compiled -> 'templates' -> 'check') from rbac.model where name = 'acl';

select rbac.drop_model('acl');
