-- alter_model changes a model's config and options where its rules are kept: what its rule tables
-- are made for stays, and the rest may change.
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

-- The same config again changes nothing, nor does keeping everything.
select pgcasbin.alter_model(conf, 'alt') from alter_conf where step = 'rule_types';
select pgcasbin.alter_model(null, 'alt');
select * from alt_closure_rewritten();

-- What differs between the model and one created with its config and options and loaded with its
-- rules: tables derived, their rows, constraints and indexes. Nothing, if alter_model leaves a
-- model as create_model makes it. Node tables hold the nodes that writes have locked so far.
create function alt_differences() returns setof text language plpgsql as $$
declare
  alt_table text;
  differs bool;
begin
  perform pgcasbin.create_model(conf, 'altfresh', coalesce((options->>'max_hierarchy_level')::int, 10),
    options->>'role_domain_wildcard')
  from pgcasbin.model where name = 'alt';
  for alt_table in select relname from pg_class
    where relnamespace = 'pgcasbin'::regnamespace and relname ~ '^rule_alt__' and relkind = 'r' order by 1
  loop
    execute format('insert into pgcasbin.%I select * from pgcasbin.%I',
      replace(alt_table, '_alt_', '_altfresh_'), alt_table);
  end loop;
  return query
    select format('%s: %s', coalesce(a.name, f.name), case when a.name is null then 'missing' else 'left over' end)
    from (select t::text as name from pgcasbin.model_tables('alt') t) a
    full join (select replace(t::text, '_altfresh', '_alt') as name from pgcasbin.model_tables('altfresh') t) f
      using (name)
    where a.name is null or f.name is null order by 1;
  for alt_table in select t::text from pgcasbin.model_tables('alt') t
    where to_regclass(replace(t::text, '_alt', '_altfresh')) is not null order by 1
  loop
    if alt_table ~ '\._' and alt_table !~ '_role_node_' then
      execute format('select exists ((table %1$s except table %2$s) union all (table %2$s except table %1$s))',
        alt_table, replace(alt_table, '_alt', '_altfresh')) into differs;
      if differs then
        return next alt_table || ': rows';
      end if;
    end if;
    return query
      with defined(model, definition) as (
        select m, replace(pg_get_constraintdef(c.oid) || ' ' || c.conname, '_altfresh', '_alt')
        from (values ('alt', alt_table), ('altfresh', replace(alt_table, '_alt', '_altfresh'))) t(m, name)
        join pg_constraint c on c.conrelid = t.name::regclass
        union all
        select m, replace(pg_get_indexdef(i.indexrelid), '_altfresh', '_alt')
        from (values ('alt', alt_table), ('altfresh', replace(alt_table, '_alt', '_altfresh'))) t(m, name)
        join pg_index i on i.indrelid = t.name::regclass
        where i.indexrelid::regclass::text !~ '_note$'
      )
      select format('%s: %s only has %s', alt_table, min(model), definition)
      from defined group by definition having count(*) = 1 order by 1;
  end loop;
  perform pgcasbin.drop_model('altfresh');
end
$$;
select * from alt_differences();

-- Changing a matcher and an effect in place: m reads objects through g2 now, so both closures
-- hold the rows as before, and e2 allows by default no more.
select pgcasbin.alter_model(replace(replace(conf,
  'm = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act', 'm = g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act'),
  'e2 = !some(where (p.eft == deny))', 'e2 = some(where (p.eft == allow))'), 'alt')
from pgcasbin.model where name = 'alt';
select * from alt_closure_rewritten();
select obj,
  pgcasbin.enforce(array['bob', obj, 'write'], 'alt') as bob_writes,
  pgcasbin.enforce(array['carol', obj], 'alt', r => 'r2', e => 'e2', m => 'm2') as carol
from (values ('doc1'), ('doc3'), ('folder1')) o(obj);
select * from alt_differences();

-- Changing a request definition's fields, with the matcher that reads them and its hint.
select pgcasbin.alter_model(replace(replace(conf,
  E'r2 = sub, obj\n#[pg_casbin.hints] req(const, var)\n', E'r2 = doc, account, tenant\n#[pg_casbin.hints] req(var, const, const), req(const, var, const)\n'),
  'm2 = g(r2.sub, p.sub) && g2(r2.obj, p.obj)', 'm2 = g(r2.account, p.sub) && g2(r2.doc, p.obj)'), 'alt')
from pgcasbin.model where name = 'alt';
select * from alt_closure_rewritten();
select * from alt_indexes where indexname ~ 'rule_alt__p_';
select pgcasbin.enforce(array['doc3', 'bob', 'acme'], 'alt', r => 'r2', m => 'm2') as bob,
  pgcasbin.enforce(array['doc3', 'alice', 'acme'], 'alt', r => 'r2', m => 'm2') as alice;
-- A request definition whose matcher still reads the old fields does not compile.
select pgcasbin.alter_model(replace(conf, 'r = sub, obj, act', 'r = user, obj, act'), 'alt')
from pgcasbin.model where name = 'alt';

-- Dropping definitions that no table is made for: the last request definition and matcher, and
-- the effect that ranks subjects, with the table derived for it.
select pgcasbin.alter_model(replace(replace(replace(conf,
  E'r2 = doc, account, tenant\n#[pg_casbin.hints] req(var, const, const), req(const, var, const)\n', ''),
  E'm2 = g(r2.account, p.sub) && g2(r2.doc, p.obj)\nm3 =', E'm2 ='),
  E'e3 = subjectPriority(p.eft) || deny\n', ''), 'alt')
from pgcasbin.model where name = 'alt';
select * from alt_tables where relname ~ 'subject';
select * from alt_closure_rewritten();
select sub, pgcasbin.enforce(array[sub, 'doc1', 'read'], 'alt', p => 'p2', m => 'm2')
from (values ('alice'), ('bob'), ('carol')) s(sub);
select pgcasbin.enforce(array['alice', 'doc1', 'read'], 'alt', p => 'p2', e => 'e3', m => 'm2');
select * from alt_differences();

-- Options: one role link followed at most, so alice is a reader but no longer staff; then a
-- wildcard domain, and none again. Every closure is rebuilt, each time.
select role, pgcasbin.has_link('alice', role, model => 'alt') from (values ('reader'), ('staff')) r(role);
select pgcasbin.alter_model(null, 'alt', max_hierarchy_level => 1);
select role, pgcasbin.has_link('alice', role, model => 'alt') from (values ('reader'), ('staff')) r(role);
select options from pgcasbin.model where name = 'alt';
select * from alt_closure_rewritten();
select * from alt_differences();
select pgcasbin.alter_model(null, 'alt', max_hierarchy_level => 0);
insert into pgcasbin.rule_alt__g3 (member, role, dom) values ('folder1', 'root', '*');
select pgcasbin.has_link('folder1', 'root', 'dom1', 'g3', 'alt');
select pgcasbin.alter_model(null, 'alt', max_hierarchy_level => 10, role_domain_wildcard => '*');
select pgcasbin.has_link('folder1', 'root', 'dom1', 'g3', 'alt');
select options from pgcasbin.model where name = 'alt';
select * from alt_closure_rewritten();
select * from alt_differences();
select pgcasbin.alter_model(null, 'alt', role_domain_wildcard => '');
select pgcasbin.has_link('folder1', 'root', 'dom1', 'g3', 'alt');
select options from pgcasbin.model where name = 'alt';
select * from alt_differences();

-- Hint leafy, added to g2 and dropped from g3: their closures are rebuilt, that of g is not.
select pgcasbin.alter_model(replace(replace(conf,
  E'g3 = _, _, _\n#[pg_casbin.hints] leafy\n', E'g3 = _, _, _\n'),
  E'g2 = _, _\n', E'g2 = _, _\n#[pg_casbin.hints] leafy\n'), 'alt')
from pgcasbin.model where name = 'alt';
select * from alt_closure_rewritten();
select member, role, depth from pgcasbin._role_closure_alt__g2 order by 1, 2;
select * from alt_indexes where indexname ~ '__g[23]_';
select obj, pgcasbin.enforce(array['bob', obj, 'write'], 'alt') as bob_writes
from (values ('doc1'), ('doc3'), ('folder1'), ('doc2')) o(obj);
select * from alt_differences();

-- Constraint tree, added to g2: its links must be a tree already. Two roles of a member and a
-- cycle are rejected, and nothing is altered.
create view alt_constraints as
  select conrelid::regclass as tbl, conname, pg_get_constraintdef(oid) as definition
  from pg_constraint
  where conrelid::regclass::text ~ '_alt__g[23]$' and contype in ('c', 'u') order by 1::text, 2;
create function alt_with_tree() returns text language sql as $$
  select replace(conf, E'g2 = _, _\n', E'g2 = _, _\n#[pg_casbin.constraints] tree\n')
  from pgcasbin.model where name = 'alt'
$$;
insert into pgcasbin.rule_alt__g2 (member, role) values ('doc1', 'folder2');
select pgcasbin.alter_model(alt_with_tree(), 'alt');
delete from pgcasbin.rule_alt__g2 where role = 'folder2';
insert into pgcasbin.rule_alt__g2 (member, role) values ('folder1', 'top'), ('top', 'folder1');
select pgcasbin.alter_model(alt_with_tree(), 'alt');
select * from alt_constraints;
delete from pgcasbin.rule_alt__g2 where member = 'top';
select * from alt_closure_rewritten();
select pgcasbin.alter_model(alt_with_tree(), 'alt');
select * from alt_constraints;
select * from alt_closure_rewritten();
insert into pgcasbin.rule_alt__g2 (member, role) values ('doc1', 'folder2');
insert into pgcasbin.rule_alt__g2 (member, role) values ('top', 'doc1');
select obj, pgcasbin.enforce(array['bob', obj, 'write'], 'alt') as bob_writes
from (values ('doc1'), ('doc3'), ('folder1'), ('top')) o(obj);
select * from alt_differences();
-- The constraints of a tree with a domain name the wildcard domain, and follow it.
select pgcasbin.alter_model(replace(conf, E'g3 = _, _, _\n', E'g3 = _, _, _\n#[pg_casbin.constraints] tree\n'), 'alt', role_domain_wildcard => '*')
from pgcasbin.model where name = 'alt';
delete from pgcasbin.rule_alt__g3 where dom = '*';
select pgcasbin.alter_model(replace(conf, E'g3 = _, _, _\n', E'g3 = _, _, _\n#[pg_casbin.constraints] tree\n'), 'alt', role_domain_wildcard => '*')
from pgcasbin.model where name = 'alt';
select * from alt_constraints where tbl::text ~ 'g3';
select pgcasbin.alter_model(null, 'alt', role_domain_wildcard => 'any');
select * from alt_constraints where tbl::text ~ 'g3';
select * from alt_differences();
-- Dropped again: a member may have two roles, and links may form a cycle.
select pgcasbin.alter_model(replace(conf, E'#[pg_casbin.constraints] tree\n', ''), 'alt', role_domain_wildcard => '')
from pgcasbin.model where name = 'alt';
select * from alt_constraints;
insert into pgcasbin.rule_alt__g2 (member, role) values ('doc1', 'folder2'), ('top', 'folder1');
select pgcasbin.enforce(array['bob', 'top', 'write'], 'alt') as bob_writes_top;
select * from alt_differences();
select * from alt_closure_rewritten();

-- What the rule tables are made for stays: an error names the first policy or role definition,
-- extra columns or hint deep that would change, and nothing is altered.
create table alt_conf_kept as select conf, options from pgcasbin.model where name = 'alt';
select pgcasbin.alter_model(conf, 'alt') from alter_conf where step = 'context';
select pgcasbin.alter_model(replace(conf, 'p = sub, obj, act', 'p = sub, obj, act, eft'), 'alt') from alt_conf_kept;
select pgcasbin.alter_model(replace(conf, 'p2 = sub, obj, act, eft', 'p2 = sub, obj, act, priority'), 'alt') from alt_conf_kept;
select pgcasbin.alter_model(replace(conf, E'g3 = _, _, _\n', E'g3 = _, _\n'), 'alt') from alt_conf_kept;
select pgcasbin.alter_model(replace(conf, E'g3 = _, _, _\n', ''), 'alt') from alt_conf_kept;
select pgcasbin.alter_model(replace(conf, 'note text', 'note text, author text'), 'alt') from alt_conf_kept;
select pgcasbin.alter_model(replace(conf, E'#[pg_casbin.extra_columns] reason text\n', ''), 'alt') from alt_conf_kept;
select pgcasbin.alter_model(replace(conf, E'g3 = _, _, _\n', E'g3 = _, _, _\n#[pg_casbin.constraints] tree\n#[pg_casbin.hints] deep\n'), 'alt') from alt_conf_kept;
-- A config or options that do not compile, and a model that does not exist.
select pgcasbin.alter_model(replace(conf, 'm2 = g(r.sub, p2.sub)', 'm2 = g(r.sub, p9.sub)'), 'alt') from alt_conf_kept;
select pgcasbin.alter_model(replace(conf, E'e2 = some(where (p.eft == allow))\n', ''), 'alt', max_hierarchy_level => 0) from alt_conf_kept;
select pgcasbin.alter_model(conf, 'missing') from alt_conf_kept;
select (m.conf, m.options) = (k.conf, k.options) as unchanged from pgcasbin.model m, alt_conf_kept k where m.name = 'alt';
select * from alt_closure_rewritten();
select sub, obj, act, note from pgcasbin.rule_alt__p order by id;

-- Only members of pgcasbin_admin alter models.
create role casbin_regress_alter;
set role casbin_regress_alter;
select pgcasbin.alter_model(null, 'alt');
reset role;
drop role casbin_regress_alter;

drop function alt_closure_rewritten, alt_differences, alt_with_tree;
drop view alt_closure, alt_indexes, alt_tables, alt_constraints;
drop table alt_closure_seen, alter_conf, alt_conf_kept;
select pgcasbin.drop_model('alt');
