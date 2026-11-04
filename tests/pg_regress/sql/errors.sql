-- Unsupported Casbin features are rejected when the model is created: application-defined
-- functions, attribute access (ABAC) and unsupported effects.
select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && myFunc(r.obj, p.obj) && r.act == p.act
$$, 'bad');

select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub.Owner == p.sub && r.obj == p.obj
$$, 'bad');

select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == permit))
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
$$, 'bad');

-- Effects are compared as written, like Casbin's effectors: e2 still reads p.eft.
select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
p2 = sub, obj, eft
[policy_effect]
e = some(where (p.eft == allow))
e2 = some(where (p2.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
$$, 'bad');

-- Model names become part of table names.
select pgcasbin.create_model('', 'Bad-Name');
select pgcasbin.create_model('', 'a__b');

-- A wildcard role domain needs a domain-scoped role definition.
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
$$, 'bad', role_domain_wildcard => '*');

select pgcasbin.enforce(array['alice', 'data', 'read'], 'missing');

select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
$$, 'err');

select pgcasbin.create_model(conf, 'err') from pgcasbin.model where name = 'err';
select pgcasbin.enforce(array['alice', 'data'], 'err');
-- Rules are checked against the model's definitions.
select pgcasbin.add_policy(array['alice', 'data', 'read'], 'g', 'err');
select pgcasbin.add_role(array['alice', 'admin'], 'g', 'err');
select pgcasbin.add_policy(array['alice', 'data', 'read', 'extra'], model => 'err');
select pgcasbin.add_policy(array['alice', null, 'read'], model => 'err');
select pgcasbin.remove_filtered_policy(2, array['read', 'x'], model => 'err');
select pgcasbin.add_policy(array['alice', 'data', 'read'], model => 'missing');
select pgcasbin.add_policy(array['alice', 'data', 'read'], model => 'err');
select p from pgcasbin.get_policy('p', 'err') p where p->>'subject' = 'alice';
insert into pgcasbin.rule (model, ptype, v0) values ('err', 'g', 'alice');

select pgcasbin.drop_model('err');
select pgcasbin.drop_model('err');
