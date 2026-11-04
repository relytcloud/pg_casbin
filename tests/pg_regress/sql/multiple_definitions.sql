-- Model configs with several request, policy, effect and matcher definitions, as Casbin loads
-- them: numbered without gaps, chosen per enforce() call.

-- A priority effect on p2 with domain roles (tests/casbin-go/cases/priority_p2).
select pgcasbin.create_model($$
[request_definition]
r = sub, obj
r2 = sub, dom, obj, act
[policy_definition]
p = sub, obj
p2 = sub, dom, obj, act, eft, priority
[role_definition]
g = _, _, _
[policy_effect]
e = some(where (p.eft == allow))
e2 = priority(p.eft) || deny
[matchers]
m = r.sub == p.sub && r.obj == p.obj
m2 = g(r2.sub, p2.sub, r2.dom) && r2.dom == p2.dom && keyMatch(r2.obj, p2.obj) && (r2.act == p2.act || p2.act == "*")
$$, 'prio');
select pgcasbin.add_policy(array['alice', 'doc'], model => 'prio');
select pgcasbin.add_policies(array[
  array['admin', 't1', '/data/*', '*', 'allow', '10'],
  array['intern', 't1', '/data/secret', 'read', 'deny', '5'],
  array['alice', 't1', '/data/secret', 'read', 'allow', '1']], 'p2', 'prio');
select pgcasbin.add_roles(array[
  array['alice', 'admin', 't1'],
  array['alice', 'intern', 't1'],
  array['carol', 'intern', 't1'],
  array['carol', 'admin', 't1']], model => 'prio');
-- The lowest priority decides: alice's own allow (1), then intern's deny (5), then admin (10).
select s.sub, a.act, pgcasbin.enforce(array[s.sub, 't1', '/data/secret', a.act], 'prio', '2')
from (values ('alice'), ('carol')) s(sub), (values ('read'), ('write')) a(act)
order by 1, 2;
-- Rules are read by field name per policy definition.
select p from pgcasbin.get_policy('p2', 'prio') p where p @> '{"eft": "deny"}';
-- Removing p2 rules changes p2 contexts only.
select pgcasbin.remove_policy(array['alice', 't1', '/data/secret', 'read', 'allow', '1'], 'p2', 'prio');
select pgcasbin.enforce(array['alice', 't1', '/data/secret', 'read'], 'prio', '2'),
       pgcasbin.enforce(array['alice', 'doc'], 'prio');
-- Rules written straight into a policy definition's partition count as well.
insert into pgcasbin.rule_prio__p2 (ptype, v0, v1, v2, v3, v4, v5)
values ('p2', 'carol', 't1', '/data/secret', 'read', 'allow', '0');
select pgcasbin.enforce(array['carol', 't1', '/data/secret', 'read'], 'prio', '2');
-- Recompiling keeps every definition.
select pgcasbin.refresh_model('prio');
select pgcasbin.enforce(array['carol', 't1', '/data/secret', 'read'], 'prio', '2');
select pgcasbin.drop_model('prio');

-- Policy definitions no matcher reads only store rules, as in the production samples.
select pgcasbin.create_model($$
[request_definition]
r = sub, obj
[policy_definition]
p = sub, obj
p2 = sub, tenant, obj
p3 = sub, tenant, obj
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj
$$, 'store');
select pgcasbin.add_policy(array['alice', 't1', 'boundary'], 'p3', 'store');
select pgcasbin.has_policy(array['alice', 't1', 'boundary'], 'p3', 'store');
select ptype, v0, v1, v2 from pgcasbin.rule_store order by ptype;
-- Like Casbin, enforce() with p3 fails: m reads p's fields, which context (r, p3, e, m) does not
-- bind.
select pgcasbin.enforce(array['alice', 'boundary'], 'store', p => 'p3');
select pgcasbin.drop_model('store');

-- Matchers that read no policy field are evaluated once against an empty rule, as in casbin-go:
-- deny rules do not count (tests/casbin-go/cases/unread_policy).
select pgcasbin.create_model($$
[request_definition]
r = sub, obj
[policy_definition]
p = sub, obj, eft
p2 = sub, obj, eft
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
e2 = !some(where (p.eft == deny))
[matchers]
m = r.sub == p.sub && r.obj == p.obj
m2 = r.sub == "root" || r.obj == "public"
$$, 'unread');
select pgcasbin.add_policies(array[
  array['root', 'x', 'deny'],
  array['alice', 'x', 'allow']], model => 'unread');
select s.sub, o.obj,
       pgcasbin.enforce(array[s.sub, o.obj], 'unread') as m,
       pgcasbin.enforce(array[s.sub, o.obj], 'unread', m => 'm2') as m2,
       pgcasbin.enforce(array[s.sub, o.obj], 'unread', p => 'p2', m => 'm2') as p2_m2,
       pgcasbin.enforce(array[s.sub, o.obj], 'unread', e => 'e2', m => 'm2') as e2_m2
from (values ('root'), ('alice'), ('bob')) s(sub), (values ('x'), ('public')) o(obj)
order by 1, 2;
-- Inlined without reading any rule table.
explain (costs off) select pgcasbin.enforce(array['root', 'x'], 'unread', m => 'm2');
select pgcasbin.drop_model('unread');

-- A matcher reading fields of two policy definitions loads, as in casbin-go, but no context can
-- evaluate it (casbin's examples/rbac_with_multiple_policy_model.conf).
select pgcasbin.create_model($$
[request_definition]
r = user, resource, action
[policy_definition]
p = role, resource, action
p2 = role, action
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.user, p.role) && r.resource == p.resource && r.action == p.action
m2 = g(r.user, p2.role) && r.action == p.action
$$, 'twop');
select pgcasbin.enforce(array['alice', 'data', 'read'], 'twop', m => 'm2');
select pgcasbin.enforce(array['alice', 'data', 'read'], 'twop', p => 'p2', m => 'm2');
select pgcasbin.drop_model('twop');

-- Definitions are numbered without gaps: Casbin never loads r1, or p3 after a missing p2.
select pgcasbin.create_model($$
[request_definition]
r = sub, obj
r1 = sub
[policy_definition]
p = sub, obj
p3 = sub
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj
$$, 'gaps');
select pgcasbin.add_policy(array['alice'], 'p3', 'gaps');
select pgcasbin.enforce(array['alice'], 'gaps', r => 'r1');
select pgcasbin.drop_model('gaps');
-- So a matcher reading r1 reads an unknown field.
select pgcasbin.create_model($$
[request_definition]
r = sub, obj
r1 = sub
[policy_definition]
p = sub, obj
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj
m2 = r1.sub == p.sub
$$, 'bad');

-- Each section needs its first definition.
select pgcasbin.create_model($$
[request_definition]
r = sub, obj
[policy_definition]
p = sub, obj
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m2 = r.sub == p.sub
$$, 'bad');

-- Every policy definition has at most 6 fields.
select pgcasbin.create_model($$
[request_definition]
r = sub, obj
[policy_definition]
p = sub, obj
p2 = a, b, c, d, e, f, g
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj
$$, 'bad');

-- Every matcher must compile, also one no context uses by default.
select pgcasbin.create_model($$
[request_definition]
r = sub, obj
r2 = sub
[policy_definition]
p = sub, obj
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj
m2 = myFunc(r2.sub)
$$, 'bad');
