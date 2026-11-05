-- Multi-tenant SaaS model in the shape of a production Casbin deployment:
--  * rules may apply to every tenant (p.tenant = '*') or every action (p.act = '*');
--  * objects are matched with keyMatch, so 'drive:*' covers every drive item;
--  * permission packages form a role hierarchy shared by all tenants (role links in domain '*');
--  * priority(p.eft) || deny: the matching rule with the lowest priority number decides;
select pgcasbin.create_model($$
[request_definition]
r = sub, tenant, obj, act

[policy_definition]
p = sub, tenant, obj, act, eft, priority

[role_definition]
g = _, _, _

[policy_effect]
e = priority(p.eft) || deny

[matchers]
m = (r.tenant == p.tenant || p.tenant == "*") && (r.act == p.act || p.act == "*") && keyMatch(r.obj, p.obj) && g(r.sub, p.sub, r.tenant)
$$, 'saas', role_domain_wildcard => '*');

insert into pgcasbin.rule_saas__p (sub, tenant, obj, act, eft, priority) values
  ('alice', 't1', 'doc:*', 'read', 'deny', '1'),
  ('tenant_admin', '*', 'doc:*', '*', 'allow', '10'),
  ('tenant_member', '*', 'doc:public', 'read', 'allow', '20'),
  ('ag::pkg_read', '*', 'drive:*', 'read', 'allow', '20'),
  ('ag::pkg_write', '*', 'drive:*', 'write', 'allow', '20');
insert into pgcasbin.rule_saas__g (member, role, dom) values
  ('alice', 'tenant_admin', 't1'),
  ('bob', 'tenant_member', 't1'),
  ('bob', 'ag::pkg_write', 't1'),
  ('carol', 'tenant_admin', 't2'),
  ('ag::pkg_manage', 'ag::pkg_write', '*'),
  ('ag::pkg_write', 'ag::pkg_read', '*');

-- Package roles reached through the shared '*' hierarchy.
select pgcasbin.has_link('bob', 'ag::pkg_read', 't1', model => 'saas'), pgcasbin.has_link('bob', 'ag::pkg_read', 't2', model => 'saas');

select r, pgcasbin.enforce(r, 'saas')
from (values
  -- alice administers t1, but a higher-priority rule denies her reading documents there.
  (array['alice', 't1', 'doc:public', 'read']),
  (array['alice', 't1', 'doc:public', 'write']),
  -- carol is admin of t2 only.
  (array['carol', 't2', 'doc:secret', 'delete']),
  (array['carol', 't1', 'doc:secret', 'delete']),
  -- bob's write package implies read through the shared hierarchy.
  (array['bob', 't1', 'drive:item-42', 'read']),
  (array['bob', 't1', 'drive:item-42', 'write']),
  (array['bob', 't1', 'drive', 'read']),
  (array['bob', 't2', 'drive:item-42', 'read'])) v(r);

-- Read rules that may grant bob drive access in t1: tenant and action can be '*' and objects are
-- prefix patterns, so match them the way the model does.
select sub, tenant, obj, act from pgcasbin.rule_saas__p p
where tenant in ('t1', '*') and act in ('read', '*') and obj like 'drive:%'
  and pgcasbin.has_link('bob', p.sub, 't1', model => 'saas')
order by id;

select ptype, count(*) from pgcasbin.rule where model = 'saas' group by ptype order by ptype;

select pgcasbin.drop_model('saas');
