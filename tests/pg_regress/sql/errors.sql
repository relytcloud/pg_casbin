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

-- A priority is a bigint that orders the rules: no matcher reads it, and no rule gives another
-- value. Left out, it is the last one.
select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act, eft, priority
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act && p.priority != "0"
$$, 'bad');
select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act, eft, priority
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
$$, 'typed');
insert into pgcasbin.rule_typed__p values (default, 'alice', 'doc1', 'read', 'allow', 'first');
insert into pgcasbin.rule_typed__p (sub, obj, act, eft) values ('alice', 'doc1', 'read', 'allow');
insert into pgcasbin.rule_typed__p values (default, 'alice', 'doc1', 'read', 'deny', '02');
select sub, obj, act, eft, priority from pgcasbin.rule_typed__p order by priority;
select v3, v4, pg_typeof(v4) from pgcasbin.rule_typed order by id;
select pgcasbin.enforce(array['alice', 'doc1', 'read'], 'typed');
select pgcasbin.drop_model('typed');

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
-- Rule tables have the model's rule types and fields only, which must not be NULL.
insert into pgcasbin.rule_err__g (member, role) values ('alice', 'admin');
insert into pgcasbin.rule_err__p (sub, obj, act, extra) values ('alice', 'data', 'read', 'x');
insert into pgcasbin.rule_err__p (sub, obj, act) values ('alice', null, 'read');
-- The views are read-only.
insert into pgcasbin.rule_err (ptype, v0) values ('p', 'alice');
insert into pgcasbin.rule (model, ptype, v0) values ('err', 'p', 'alice');
-- A policy field cannot be named id, the column of insertion order.
select pgcasbin.create_model(replace(conf, 'p = sub, obj, act', 'p = id, obj, act'), 'err2')
from pgcasbin.model where name = 'err';

select pgcasbin.drop_model('err');
select pgcasbin.drop_model('err');
