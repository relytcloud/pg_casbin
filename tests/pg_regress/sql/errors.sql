-- Unsupported Casbin features are rejected when the model is created: application-defined
-- functions, attribute access (ABAC) and unsupported effects.
select casbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && myFunc(r.obj, p.obj) && r.act == p.act
$$, 'bad');

select casbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub.Owner == p.sub && r.obj == p.obj
$$, 'bad');

select casbin.create_model($$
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
select casbin.create_model($$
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
select casbin.create_model('', 'Bad-Name');
select casbin.create_model('', 'a__b');

-- A wildcard role domain needs a domain-scoped role definition.
select casbin.create_model($$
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

select casbin.enforce(array['alice', 'data', 'read'], 'missing');

select casbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
$$, 'err');

select casbin.create_model(conf, 'err') from casbin.model where name = 'err';
select casbin.enforce(array['alice', 'data'], 'err');
-- Rules are checked against the model's definitions.
select casbin.add_policy(array['alice', 'data', 'read'], 'g', 'err');
select casbin.add_role(array['alice', 'admin'], 'g', 'err');
select casbin.add_policy(array['alice', 'data', 'read', 'extra'], model => 'err');
select casbin.add_policy(array['alice', null, 'read'], model => 'err');
select casbin.remove_filtered_policy(2, array['read', 'x'], model => 'err');
select casbin.add_policy(array['alice', 'data', 'read'], model => 'missing');
select casbin.add_policy(array['alice', 'data', 'read'], model => 'err');
select p from casbin.get_policy('p', 'err') p where p->>'subject' = 'alice';
insert into casbin.rule (model, ptype, v0) values ('err', 'g', 'alice');

select casbin.drop_model('err');
select casbin.drop_model('err');
