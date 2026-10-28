-- Unsupported Casbin features are rejected when the model is created: application-defined
-- functions, attribute access (ABAC) and unsupported effects.
select rbac.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && myFunc(r.obj, p.obj) && r.act == p.act
$$, 'bad');

select rbac.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub.Owner == p.sub && r.obj == p.obj
$$, 'bad');

select rbac.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == permit))
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
$$, 'bad');

-- One policy type per model, like Casbin's default enforce context.
select rbac.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
p2 = sub, obj
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
$$, 'bad');

-- Model names become part of table names.
select rbac.create_model('', 'Bad-Name');
select rbac.create_model('', 'a__b');

-- A wildcard role domain needs a domain-scoped role definition.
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
$$, 'bad', role_domain_wildcard => '*');

select rbac.enforce(array['alice', 'data', 'read'], 'missing');

select rbac.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
$$, 'err');

select rbac.create_model(conf, 'err') from rbac.model where name = 'err';
select rbac.enforce(array['alice', 'data'], 'err');
-- Rules are checked against the model's definitions.
select rbac.add_policy(array['alice', 'data', 'read'], 'g', 'err');
select rbac.add_role(array['alice', 'admin'], 'g', 'err');
select rbac.add_policy(array['alice', 'data', 'read', 'extra'], model => 'err');
select rbac.add_policy(array['alice', null, 'read'], model => 'err');
select rbac.remove_filtered_policy(2, array['read', 'x'], model => 'err');
select rbac.add_policy(array['alice', 'data', 'read'], model => 'missing');
select rbac.add_policy(array['alice', 'data', 'read'], model => 'err');
select p from rbac.get_policy('p', 'err') p where p->>'subject' = 'alice';
insert into rbac.rule (model, ptype, v0) values ('err', 'g', 'alice');

select rbac.drop_model('err');
select rbac.drop_model('err');
