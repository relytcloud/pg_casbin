-- alter_model changes a model's config where its rules are kept: it adds definitions, with the
-- tables of new rule types, and adds, changes or drops the hints of request definitions.
set max_parallel_workers_per_gather = 0;

create table alter_conf (step text primary key, conf text not null);
insert into alter_conf values ('created', $$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
#[pg_casbin.extra_columns] note text
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
$$);
select pgcasbin.create_model(conf, 'alt') from alter_conf where step = 'created';

insert into pgcasbin.rule_alt__p (sub, obj, act, note) values
  ('reader', 'doc1', 'read', 'kept'),
  ('writer', 'folder1', 'write', 'kept'),
  ('alice', 'doc2', 'read', null);
insert into pgcasbin.rule_alt__g (member, role) values ('alice', 'reader'), ('bob', 'writer');
insert into pgcasbin.rule_alt__g2 (member, role) values ('doc1', 'folder1'), ('doc3', 'folder1');
create index rule_alt__p_note on pgcasbin.rule_alt__p (note);

-- The tables of the model, and the indexes besides primary keys.
create view alt_tables as
  select c.relname, c.relowner::regrole as owner
  from pg_class c
  where c.relnamespace = 'pgcasbin'::regnamespace and c.relkind = 'r' and c.relname like '%\_alt\_\_%'
  order by c.relname;
create view alt_indexes as
  select indexname, regexp_replace(indexdef, '.* USING ', '') as index
  from pg_indexes
  where schemaname = 'pgcasbin' and tablename like '%\_alt\_\_%' and indexname !~ '_pkey$'
  order by indexname;
-- Closure rows and the transactions that wrote them, to tell the closures rebuilt since the last
-- look at them.
create view alt_closure as
  select 'g' as gtype, xmin::text as written_by, member, role, depth from pgcasbin._role_closure_alt__g
  union all
  select 'g2', xmin::text, member, role, depth from pgcasbin._role_closure_alt__g2;
create table alt_closure_seen as select * from alt_closure;
create function alt_closure_rewritten() returns table (gtype text, closure_rows bigint, rewritten bigint)
language sql begin atomic
  with compared as (
    select now.gtype, seen.gtype is null as rewritten
    from alt_closure now left join alt_closure_seen seen using (gtype, written_by, member, role, depth)
  ), counted as (
    select compared.gtype, count(*) as closure_rows, count(*) filter (where compared.rewritten) as rewritten
    from compared group by compared.gtype
  ), forgotten as (
    delete from alt_closure_seen
  ), remembered as (
    insert into alt_closure_seen select * from alt_closure
  )
  select * from counted order by 1;
end;

select * from alt_tables;
select * from alt_indexes;

-- Adding a hint re-creates the suggested indexes, one per shape; the user's index, the rules and
-- the closures stay as they are.
insert into alter_conf
select 'hinted', replace(conf, E'r = sub, obj, act\n', E'r = sub, obj, act\n#[pg_casbin.hints] req(var, const, const), req(const, var, const)\n')
from alter_conf where step = 'created';
select pgcasbin.alter_model(conf, 'alt') from alter_conf where step = 'hinted';
select * from alt_indexes;
select * from alt_closure_rewritten();
select sub, obj, act, note from pgcasbin.rule_alt__p order by id;
select conf like '%#[pg_casbin.hints] req(var, const, const), req(const, var, const)%' as stored
from pgcasbin.model where name = 'alt';
select sub, pgcasbin.enforce(array[sub, 'doc1', 'read'], 'alt')
from (values ('alice'), ('bob')) s(sub);

-- Changing it, and dropping it.
insert into alter_conf
select 'rehinted', replace(conf, 'req(var, const, const), req(const, var, const)', 'req(const, const, var)')
from alter_conf where step = 'hinted';
select pgcasbin.alter_model(conf, 'alt') from alter_conf where step = 'rehinted';
select * from alt_indexes;
select pgcasbin.alter_model(conf, 'alt') from alter_conf where step = 'created';
select * from alt_indexes;
select * from alt_closure_rewritten();

-- Adding an enforce context: a request definition with its own hint, an effect and a matcher over
-- the rules there are. Its matcher is the first to look objects up in g2, whose closure is rebuilt
-- with the rows that lets an object match itself; that of g is kept.
insert into alter_conf
select 'context', replace(replace(replace(conf,
  E'r = sub, obj, act\n', E'r = sub, obj, act\nr2 = sub, obj\n#[pg_casbin.hints] req(const, var)\n'),
  E'e = some(where (p.eft == allow))\n', E'e = some(where (p.eft == allow))\ne2 = !some(where (p.eft == deny))\n'),
  E'r.act == p.act\n', E'r.act == p.act\nm2 = g(r2.sub, p.sub) && g2(r2.obj, p.obj)\n')
from alter_conf where step = 'created';
select pgcasbin.alter_model(conf, 'alt') from alter_conf where step = 'context';
select * from alt_tables;
select * from alt_indexes;
select * from alt_closure_rewritten();
select obj,
  pgcasbin.enforce(array['bob', obj], 'alt', r => 'r2', m => 'm2') as bob,
  pgcasbin.enforce(array['alice', obj], 'alt', r => 'r2', m => 'm2') as alice,
  pgcasbin.enforce(array['alice', obj, 'read'], 'alt') as alice_reads
from (values ('doc1'), ('doc2'), ('doc3'), ('folder1')) o(obj);
-- Writes keep the rebuilt closure current.
insert into pgcasbin.rule_alt__p (sub, obj, act) values ('alice', 'doc4', 'read');
select pgcasbin.enforce(array['alice', 'doc4'], 'alt', r => 'r2', m => 'm2');
select * from alt_closure_rewritten();

-- Adding rule types: a policy definition with an effect column and a role definition, each with
-- its table, in the model's view and granted like the others; and an effect that ranks subjects,
-- with the table it derives from g.
insert into alter_conf
select 'rule_types', replace(replace(replace(replace(conf,
  E'#[pg_casbin.extra_columns] note text\n', E'#[pg_casbin.extra_columns] note text\np2 = sub, obj, act, eft\n#[pg_casbin.extra_columns] reason text\n'),
  E'g2 = _, _\n', E'g2 = _, _\ng3 = _, _, _\n#[pg_casbin.hints] leafy\n'),
  E'e2 = !some(where (p.eft == deny))\n', E'e2 = !some(where (p.eft == deny))\ne3 = subjectPriority(p.eft) || deny\n'),
  E'g2(r2.obj, p.obj)\n', E'g2(r2.obj, p.obj)\nm3 = g(r.sub, p2.sub) && r.obj == p2.obj && r.act == p2.act\n')
from alter_conf where step = 'context';
select pgcasbin.alter_model(conf, 'alt') from alter_conf where step = 'rule_types';
-- g is read by the new matcher and effect, g2 by neither.
select * from alt_closure_rewritten();
select * from alt_tables;
select * from alt_indexes;
\d pgcasbin.rule_alt__p2
select has_table_privilege('pgcasbin_writer', 'pgcasbin.rule_alt__p2', 'insert') as writer,
  has_table_privilege('pgcasbin_reader', 'pgcasbin._role_closure_alt__g3', 'select') as reader;
insert into pgcasbin.rule_alt__g (member, role) values ('reader', 'staff');
insert into pgcasbin.rule_alt__p2 (sub, obj, act, eft, reason) values
  ('staff', 'doc1', 'read', 'deny', 'by default'),
  ('reader', 'doc1', 'read', 'allow', 'readers read'),
  ('bob', 'doc1', 'read', 'allow', null);
insert into pgcasbin.rule_alt__g3 (member, role, dom) values ('doc1', 'folder1', 'dom1');
select ptype, v0, v1, v2, v3 from pgcasbin.rule_alt where ptype in ('p2', 'g3') order by id;
select * from alt_closure_rewritten();
select member, role, dom from pgcasbin._role_closure_alt__g3 order by 1, 2, 3;
-- The nearer role decides for alice; carol has none.
select sub, pgcasbin.enforce(array[sub, 'doc1', 'read'], 'alt', p => 'p2', e => 'e3', m => 'm3')
from (values ('alice'), ('bob'), ('carol')) s(sub);
-- The contexts there were decide as before.
select pgcasbin.enforce(array['alice', 'doc1', 'read'], 'alt') as alice_reads,
  pgcasbin.enforce(array['bob', 'doc3'], 'alt', r => 'r2', m => 'm2') as bob;

-- The same config again changes nothing.
select pgcasbin.alter_model(conf, 'alt') from alter_conf where step = 'rule_types';
select * from alt_closure_rewritten();

-- What is there stays: an error names the first definition, extra columns or role flags that
-- would change, and nothing is altered.
select pgcasbin.alter_model(conf, 'alt') from alter_conf where step = 'context';
select pgcasbin.alter_model(replace(conf, E'r2 = sub, obj\n#[pg_casbin.hints] req(const, var)\n', E'r2 = sub, obj, act\n'), 'alt') from alter_conf where step = 'rule_types';
select pgcasbin.alter_model(replace(conf, 'p = sub, obj, act', 'p = sub, obj, act, eft'), 'alt') from alter_conf where step = 'rule_types';
select pgcasbin.alter_model(replace(conf, E'g3 = _, _, _\n#[pg_casbin.hints] leafy\n', ''), 'alt') from alter_conf where step = 'rule_types';
select pgcasbin.alter_model(replace(conf, 'e2 = !some(where (p.eft == deny))', 'e2 = some(where (p.eft == allow))'), 'alt') from alter_conf where step = 'rule_types';
select pgcasbin.alter_model(replace(conf, 'r.obj == p.obj', 'keyMatch(r.obj, p.obj)'), 'alt') from alter_conf where step = 'rule_types';
select pgcasbin.alter_model(replace(conf, 'note text', 'note text, author text'), 'alt') from alter_conf where step = 'rule_types';
select pgcasbin.alter_model(replace(conf, E'#[pg_casbin.hints] leafy\n', ''), 'alt') from alter_conf where step = 'rule_types';
select pgcasbin.alter_model(replace(conf, E'g2 = _, _\n', E'g2 = _, _\n#[pg_casbin.constraints] tree\n'), 'alt') from alter_conf where step = 'rule_types';
-- A config that does not compile, and a model that does not exist.
select pgcasbin.alter_model(replace(conf, 'm3 = g(r.sub, p2.sub)', 'm3 = g(r.sub, p9.sub)'), 'alt') from alter_conf where step = 'rule_types';
select pgcasbin.alter_model(conf, 'missing') from alter_conf where step = 'created';
select conf = (select conf from alter_conf where step = 'rule_types') as unchanged from pgcasbin.model where name = 'alt';

-- Only members of pgcasbin_admin alter models.
create role casbin_regress_alter;
set role casbin_regress_alter;
select pgcasbin.alter_model('', 'alt');
reset role;
drop role casbin_regress_alter;

drop function alt_closure_rewritten;
drop view alt_closure, alt_indexes, alt_tables;
drop table alt_closure_seen, alter_conf;
select pgcasbin.drop_model('alt');
