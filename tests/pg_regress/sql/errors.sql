-- Unsupported Casbin features are rejected when the model is created.
select rbac.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && keyMatch(r.obj, p.obj) && r.act == p.act
$$, 'bad');

select rbac.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj || r.sub == "root"
$$, 'bad');

select rbac.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
$$, 'bad');

-- Model names become part of table names.
select rbac.create_model('', 'Bad-Name');
select rbac.create_model('', 'a__b');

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
select * from rbac.enforce_set(array['alice', 'data', 'read'], 'err');
select * from rbac.enforce_set(array[null, null, 'read'], 'err');
select * from rbac.load_policy('g, alice, admin', 'err');
select * from rbac.load_policy('p, a, b, c, d', 'err');
select * from rbac.load_policy('p, a, b, c', 'err', mode => 'upsert');
insert into rbac.rule (model, ptype, v0) values ('err', 'g', 'alice');

select rbac.drop_model('err');
select rbac.drop_model('err');
