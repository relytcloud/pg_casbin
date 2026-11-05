-- A drive's item-level ACL: grants (p) name a node and a role and may expire, g2 links each node
-- to its parent unless it stops inheritance, and g lists the actions each role implies.
set max_parallel_workers_per_gather = 0;

select pgcasbin.create_model($$
[request_definition]
r = sub, dom, obj, act, now
[policy_definition]
p = sub, dom, obj, act, exp
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.dom == p.dom && g2(r.obj, p.obj) && g(p.act, r.act) && (p.exp == "" || r.now < p.exp)
$$, 'drive', max_hierarchy_level => 64);

insert into pgcasbin.rule_drive__g (member, role) values
  ('viewer', 'read'), ('editor', 'viewer'), ('editor', 'update'),
  ('editor', 'create'), ('editor', 'delete'), ('manager', 'editor'),
  ('manager', 'manage');

-- root
-- |- team (stops inheritance) - doc
-- |- shared - file
-- `- homes - home0 .. home1999 (each stops inheritance)
create table inode (id text primary key, parent text);
insert into inode values ('root', null), ('team', 'root'), ('doc', 'team'), ('shared', 'root'),
  ('file', 'shared'), ('homes', 'root');
insert into inode select 'home' || j, 'homes' from generate_series(0, 1999) j;
insert into pgcasbin.rule_drive__g2 (member, role) values
  ('doc', 'team'), ('shared', 'root'), ('file', 'shared'), ('homes', 'root');

insert into pgcasbin.rule_drive__p (sub, dom, obj, act, exp) values
  ('tenant', 'd', 'root', 'viewer', ''),
  ('team1', 'd', 'team', 'editor', ''),
  ('u3', 'd', 'team', 'manager', ''),
  ('u2', 'd', 'shared', 'editor', '2026-01-01T00:00:00Z'),
  ('u6', 'd', 'shared', 'editor', '2027-01-01T00:00:00Z');
-- Each home directory has its owner; u1 may read every 100th.
insert into pgcasbin.rule_drive__p (sub, dom, obj, act)
  select 'u' || (j + 100), 'd', 'home' || j, 'manager' from generate_series(0, 1999) j
  union all
  select 'u1', 'd', 'home' || j, 'viewer' from generate_series(0, 1999, 100) j;
analyze inode;
analyze pgcasbin.rule_drive__p, pgcasbin.rule_drive__g, pgcasbin.rule_drive__g2;
analyze pgcasbin._role_closure_drive__g, pgcasbin._role_closure_drive__g2;

-- Permission bits (read 1, update 2, create 4, delete 8, manage 16) of each subject set on each
-- node, as of 2026-06-01: a subject set holds an action if any of its subjects does.
create function bits(subjects text[], node text) returns int language sql as $$
  select coalesce(sum(bit), 0)::int from (values ('read', 1), ('update', 2), ('create', 4), ('delete', 8),
    ('manage', 16)) a(act, bit)
  where exists (select 1 from unnest(subjects) s
    where pgcasbin.enforce(array[s, 'd', node, a.act, '2026-06-01T00:00:00Z'], 'drive'))
$$;
select subjects, node, bits(subjects, node)
from (values (array['u1', 'tenant']), (array['u2', 'tenant', 'team1']),
             (array['u3']), (array['u6']), (array['u105'])) s(subjects),
     (values ('root'), ('team'), ('doc'), ('shared'), ('file'), ('home0'), ('home5'), ('home100')) n(node)
order by 1, 2;

-- Listing a directory where few children are visible: the subjects are a known set, so enforce
-- lists the nodes they may read, and the plan looks those up by key before checking each one's
-- grants by its ancestors (an array, one index probe each).
explain (costs off)
select i.id from inode i
where i.parent = 'homes' and exists (
  select 1 from unnest(array['u1', 'tenant']) s
  where pgcasbin.enforce(array[s, 'd', i.id, 'read', '2026-06-01T00:00:00Z'], 'drive'))
order by i.id limit 100;
select i.id from inode i
where i.parent = 'homes' and exists (
  select 1 from unnest(array['u1', 'tenant']) s
  where pgcasbin.enforce(array[s, 'd', i.id, 'read', '2026-06-01T00:00:00Z'], 'drive'))
order by i.id limit 100;

-- Moving a directory, stopping and restoring inheritance update what its subtree inherits.
update pgcasbin.rule_drive__g2 set role = 'team' where (member, role) = ('file', 'shared');
select bits(array['team1'], 'file') as moved_to_team, bits(array['u6'], 'file') as from_shared;
delete from pgcasbin.rule_drive__g2 where (member, role) = ('shared', 'root');
select bits(array['tenant'], 'shared') as stopped;
insert into pgcasbin.rule_drive__g2 (member, role) values ('shared', 'root');
select bits(array['tenant'], 'shared') as restored;

drop function bits;
drop table inode;
select pgcasbin.drop_model('drive');
