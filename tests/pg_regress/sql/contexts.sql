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

insert into pgcasbin.rule_ctx__p (sub, obj, act) values
  ('reader', 'doc1', 'read'),
  ('writer', 'doc1', 'write');
-- p2 rules are in their own table.
insert into pgcasbin.rule_ctx__p2 (sub, obj, eft) values
  ('reader', '/docs/*', 'allow'),
  ('alice', '/docs/secret', 'deny');
insert into pgcasbin.rule_ctx__g (member, role) values
  ('alice', 'reader'),
  ('bob', 'reader');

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
set client_min_messages = debug1;
explain (costs off)
select path from ctx_docs d where pgcasbin.enforce(array['alice', d.path], 'ctx', '2');
reset client_min_messages;
select path from ctx_docs d where pgcasbin.enforce(array['alice', d.path], 'ctx', '2');

-- Two checks of one key: one join, the second deciding the paths that the first allows among those of
-- the query's rows.
set client_min_messages = debug1;
explain (costs off)
select path from ctx_docs d
where path <> '/x' and pgcasbin.enforce(array['alice', d.path], 'ctx', '2', e => 'e')
  and pgcasbin.enforce(array['bob', d.path], 'ctx', '2');
reset client_min_messages;
select path from ctx_docs d
where path <> '/x' and pgcasbin.enforce(array['alice', d.path], 'ctx', '2', e => 'e')
  and pgcasbin.enforce(array['bob', d.path], 'ctx', '2');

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
