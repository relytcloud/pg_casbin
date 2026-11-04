-- Several request, policy, effect and matcher definitions; an enforce context picks one of each,
-- as Casbin's EnforceContext does.
select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
r2 = sub, obj
[policy_definition]
p = sub, obj, act
p2 = sub, obj, eft
[role_definition]
g = _, _
[policy_effect]
e = some(where (p.eft == allow))
e2 = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
m2 = g(r2.sub, p2.sub) && keyMatch(r2.obj, p2.obj)
$$, 'ctx');

select pgcasbin.add_policies(array[
  array['reader', 'doc1', 'read'],
  array['writer', 'doc1', 'write']], model => 'ctx');
-- p2 rules: the rule type is the second argument.
select pgcasbin.add_policies(array[
  array['reader', '/docs/*', 'allow'],
  array['alice', '/docs/secret', 'deny']], 'p2', 'ctx');
select pgcasbin.add_roles(array[
  array['alice', 'reader'],
  array['bob', 'reader']], model => 'ctx');

-- The default context r, p, e, m.
select pgcasbin.enforce(array['alice', 'doc1', 'read'], 'ctx');
-- Context '2' is r2, p2, e2, m2: alice's deny rule overrides the role's allow.
select s.sub, pgcasbin.enforce(array[s.sub, '/docs/secret'], 'ctx', '2')
from (values ('alice'), ('bob')) s(sub);
-- r, p, e, m name single definitions: with e, any allow wins.
select pgcasbin.enforce(array['alice', '/docs/secret'], 'ctx', '2', e => 'e');
select pgcasbin.enforce(array['alice', '/docs/secret'], 'ctx', r => 'r2', p => 'p2', m => 'm2');

-- Inlined like the default context, over the p2 rules.
create table ctx_docs (path text primary key);
insert into ctx_docs values ('/docs/a'), ('/docs/secret'), ('/x');
explain (costs off)
select path from ctx_docs d where pgcasbin.enforce(array['alice', d.path], 'ctx', '2');
select path from ctx_docs d where pgcasbin.enforce(array['alice', d.path], 'ctx', '2');

-- A context argument that is not a constant runs per row.
set client_min_messages = notice;
select path from ctx_docs d where pgcasbin.enforce(array['alice', d.path], 'ctx', '' || '2');
reset client_min_messages;

-- Definitions must exist, and the matcher may read only the context's r and p.
select pgcasbin.enforce(array['alice', '/docs/a'], 'ctx', '3');
select pgcasbin.enforce(array['alice', '/docs/a'], 'ctx', e => 'e1');
select pgcasbin.enforce(array['alice', '/docs/a'], 'ctx', '2', m => 'm');
select pgcasbin.enforce(array['alice', '/docs/a', 'read'], 'ctx', p => 'p2');
-- The request has the fields of the context's request definition.
select pgcasbin.enforce(array['alice', '/docs/a', 'read'], 'ctx', '2');

drop table ctx_docs;
select pgcasbin.drop_model('ctx');
