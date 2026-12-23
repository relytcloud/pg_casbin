-- Logical replication of pg_casbin from the test's database (the primary) to database replica of
-- the same instance, as docs/logical_replication.md describes: models replicate with their rows of
-- pgcasbin.model, rules and derived tables with theirs.
select current_database() as primary_db \gset

-- Row count and digest of each table of model m.
create function model_digest(m text, out tbl text, out n bigint, out digest text)
returns setof record language plpgsql as $$
declare t regclass;
begin
  for t in select pgcasbin.model_tables(m) loop
    tbl := t::text;
    execute format('select count(*), md5(coalesce(string_agg(r::text, '','' order by r::text), '''')) from %s r', t)
      into n, digest;
    return next;
  end loop;
end $$;

-- Waits until the subscription of slot `slot` has applied all the instance's WAL so far and this
-- database has synced all its tables.
create procedure wait_replicated(slot text default 'pgcasbin') language plpgsql as $$
declare target pg_lsn := pg_current_wal_lsn();
begin
  for i in 1..600 loop
    if (select confirmed_flush_lsn >= target from pg_replication_slots where slot_name = slot)
       and not exists (select from pg_subscription_rel where srsubstate <> 'r') then
      return;
    end if;
    commit;
    perform pg_sleep(0.05);
  end loop;
  raise exception 'replication did not catch up';
end $$;

-- The tables of model m whose rows differ between the primary (digest want) and this database.
create function model_diff(m text, want json)
returns table (tbl text, primary_rows bigint, replica_rows bigint) language sql as $$
  select coalesce(w.tbl, d.tbl), w.n, d.n
  from json_to_recordset(want) w(tbl text, n bigint, digest text)
  full join model_digest(m) d using (tbl)
  where w.digest is distinct from d.digest
$$;

-- Model configs, created on both sides.
create table conf (model text primary key, conf text not null);
insert into conf values ('docs', $$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[role_definition]
g = _, _
g2 = _, _
#[pg_casbin.constraints] tree
#[pg_casbin.hints] leafy, deep
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act
$$), ('prio', $$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act, eft
[role_definition]
g = _, _
[policy_effect]
e = subjectPriority(p.eft) || deny
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
$$), ('prio_v2', $$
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
$$);

-- The replicas start as copies of this database, helpers and pg_casbin included: replica of every
-- model, partial of model docs.
\c postgres
create database replica template :primary_db;
create database partial template :primary_db;
\c :primary_db
select format('host=%s port=%s dbname=%s', current_setting('unix_socket_directories'),
  current_setting('port'), current_database()) as conninfo \gset

-- A model with rules before replication starts.
select pgcasbin.create_model(conf, model) from conf where model = 'docs';
insert into pgcasbin.rule_docs__g (member, role) values
  ('alice', 'reader'), ('bob', 'editor'), ('editor', 'reader');
insert into pgcasbin.rule_docs__g2 (member, role) values
  ('team', 'root'), ('doc1', 'team'), ('shared', 'root'), ('doc2', 'shared');
insert into pgcasbin.rule_docs__p (sub, obj, act) values
  ('reader', 'team', 'read'), ('editor', 'root', 'write');

create publication pgcasbin_model for table pgcasbin.model;
create publication pgcasbin for tables in schema pgcasbin;
select from pg_create_logical_replication_slot('pgcasbin', 'pgoutput');

-- Models first, whose replicated rows create their tables, then the tables' rows.
\c replica
create subscription pgcasbin connection :'conninfo' publication pgcasbin_model
  with (create_slot = false, slot_name = 'pgcasbin');
call wait_replicated();
select name from pgcasbin.model;
alter subscription pgcasbin add publication pgcasbin;
call wait_replicated();

\c :primary_db
select json_agg(d) as want from model_digest('docs') d \gset
\c replica
select * from model_diff('docs', :'want');
-- The replica's tables are granted to the roles as the primary's.
select has_table_privilege('pgcasbin_reader', 'pgcasbin._role_closure_docs__g', 'select') as reader,
       has_table_privilege('pgcasbin_writer', 'pgcasbin.rule_docs__p', 'insert') as writer;
select pgcasbin.enforce(array['alice', 'doc1', 'read'], 'docs') as alice_reads_doc1,
  pgcasbin.enforce(array['alice', 'doc2', 'read'], 'docs') as alice_reads_doc2,
  pgcasbin.enforce(array['bob', 'doc2', 'write'], 'docs') as bob_writes_doc2;

-- Replicating some models: a row filter publishes their rows of pgcasbin.model, and a list their
-- tables.
\c :primary_db
create publication pgcasbin_model_docs for table pgcasbin.model where (name in ('docs'));
create publication pgcasbin_docs;
select format('alter publication pgcasbin_docs add table %s', string_agg(t::text, ', '))
from pgcasbin.model_tables('docs') t \gexec
select from pg_create_logical_replication_slot('partial', 'pgoutput');
\c partial
create subscription partial connection :'conninfo' publication pgcasbin_model_docs
  with (create_slot = false, slot_name = 'partial');
call wait_replicated('partial');
alter subscription partial add publication pgcasbin_docs;
call wait_replicated('partial');

-- Changes of rules, one at a time and in bulk.
\c :primary_db
insert into pgcasbin.rule_docs__g (member, role) values ('carol', 'editor');
delete from pgcasbin.rule_docs__g where member = 'bob';
update pgcasbin.rule_docs__g2 set role = 'team' where member = 'shared';
insert into pgcasbin.rule_docs__g2 (member, role)
select 'file' || i, case when i % 2 = 0 then 'team' else 'shared' end from generate_series(1, 200) i;
copy pgcasbin.rule_docs__g (member, role) from stdin;
dave	reader
erin	editor
\.
select json_agg(d) as want from model_digest('docs') d \gset
\c replica
call wait_replicated();
select * from model_diff('docs', :'want');
select pgcasbin.enforce(array['alice', 'doc2', 'read'], 'docs') as alice_reads_doc2,
  pgcasbin.enforce(array['bob', 'doc2', 'write'], 'docs') as bob_writes_doc2,
  pgcasbin.enforce(array['carol', 'file7', 'write'], 'docs') as carol_writes_file7,
  pgcasbin.enforce(array['dave', 'file8', 'read'], 'docs') as dave_reads_file8;

-- Truncating rule tables.
\c :primary_db
truncate pgcasbin.rule_docs__g;
select json_agg(d) as want from model_digest('docs') d \gset
\c replica
call wait_replicated();
select * from model_diff('docs', :'want');
select pgcasbin.enforce(array['alice', 'doc1', 'read'], 'docs') as alice_reads_doc1,
  pgcasbin.enforce(array['reader', 'doc1', 'read'], 'docs') as reader_reads_doc1;

-- A model created after replication started: its tables exist once its row is replicated, and
-- have its rows once the subscription is refreshed.
\c :primary_db
select pgcasbin.create_model(conf, model) from conf where model = 'prio';
insert into pgcasbin.rule_prio__g (member, role) values ('alice', 'staff'), ('staff', 'everyone');
insert into pgcasbin.rule_prio__p (sub, obj, act, eft) values
  ('everyone', 'doc', 'read', 'allow'), ('staff', 'doc', 'read', 'deny'),
  ('alice', 'doc', 'read', 'allow');
\c replica
call wait_replicated();
select pgcasbin.model_tables('prio');
alter subscription pgcasbin refresh publication;
call wait_replicated();
\c :primary_db
insert into pgcasbin.rule_prio__g (member, role) values ('bob', 'staff');
select json_agg(d) as want from model_digest('prio') d \gset
\c replica
call wait_replicated();
select * from model_diff('prio', :'want');
select pgcasbin.enforce(array['alice', 'doc', 'read'], 'prio') as alice_reads,
  pgcasbin.enforce(array['bob', 'doc', 'read'], 'prio') as bob_reads;

-- A replica session that compiled a model sees it re-created with another config.
\setenv PRIMARY_DB :primary_db
\! psql -X -q -A -t -d "$PRIMARY_DB" -c "select pgcasbin.drop_model('prio')" -c "select pgcasbin.create_model(conf, 'prio') from conf where model = 'prio_v2'" -c "insert into pgcasbin.rule_prio__g (member, role) values ('bob', 'staff')" -c "insert into pgcasbin.rule_prio__p (sub, obj, act) values ('staff', 'doc', 'read')"
call wait_replicated();
alter subscription pgcasbin refresh publication;
call wait_replicated();
select pgcasbin.enforce(array['alice', 'doc', 'read'], 'prio') as alice_reads,
  pgcasbin.enforce(array['bob', 'doc', 'read'], 'prio') as bob_reads;

-- Dropping a model.
\c :primary_db
select pgcasbin.drop_model('prio');
\c replica
call wait_replicated();
select name from pgcasbin.model;
select count(*) as prio_tables from pgcasbin.model_tables('prio');
select srrelid::regclass from pg_subscription_rel order by srrelid::regclass::text;

-- An altered model: subscribers create the table of its new rule type, constrain the links of g
-- as the tree it becomes and re-create the suggested indexes when its row arrives, and have the
-- table's rows once it is published and the subscription refreshed. The paths of g2, rebuilt for
-- the new matcher, replicate as rows.
\c :primary_db
select pgcasbin.alter_model(replace(replace(replace(replace(conf,
  E'g = _, _\n', E'g = _, _\n#[pg_casbin.constraints] tree\n'),
  E'r = sub, obj, act\n', E'r = sub, obj, act\n#[pg_casbin.hints] req(const, var, const)\n'),
  E'p = sub, obj, act\n', E'p = sub, obj, act\np2 = sub, obj\n'),
  E'r.act == p.act\n', E'r.act == p.act\nm2 = r.sub == p2.sub && g2(r.obj, p2.obj)\n'), 'docs')
from conf where model = 'docs';
insert into pgcasbin.rule_docs__p2 (sub, obj) values ('frank', 'team'), ('grace', 'file7');
alter publication pgcasbin_docs add table pgcasbin.rule_docs__p2;
select json_agg(d) as want from model_digest('docs') d \gset
\c replica
call wait_replicated();
select indexrelid::regclass, pg_get_indexdef(indexrelid) ~ '\(sub, act, obj\)' as constant_columns_lead
from pg_index where indrelid = 'pgcasbin.rule_docs__p'::regclass and not indisprimary;
select count(*) as p2_rules from pgcasbin.rule_docs__p2;
select conrelid::regclass, conname from pg_constraint
where conrelid::regclass::text ~ '_docs__g$' and contype in ('c', 'u') and conname !~ 'depth' order by 1::text, 2;
alter subscription pgcasbin refresh publication;
call wait_replicated();
select * from model_diff('docs', :'want');
select pgcasbin.enforce(array['frank', 'file8', ''], 'docs', p => 'p2', m => 'm2') as frank_file8,
  pgcasbin.enforce(array['grace', 'file7', ''], 'docs', p => 'p2', m => 'm2') as grace_file7,
  pgcasbin.enforce(array['grace', 'file8', ''], 'docs', p => 'p2', m => 'm2') as grace_file8;

-- partial has model docs only, as on the primary.
\c :primary_db
select json_agg(d) as want from model_digest('docs') d \gset
\c partial
call wait_replicated('partial');
alter subscription partial refresh publication;
call wait_replicated('partial');
select name from pgcasbin.model;
select * from model_diff('docs', :'want');
select pgcasbin.enforce(array['reader', 'file8', 'read'], 'docs') as reader_reads_file8;

-- Nothing failed to apply.
select subname, apply_error_count, sync_error_count from pg_stat_subscription_stats order by subname;

alter subscription partial disable;
alter subscription partial set (slot_name = none);
drop subscription partial;
\c replica

alter subscription pgcasbin disable;
alter subscription pgcasbin set (slot_name = none);
drop subscription pgcasbin;
\c :primary_db
select pg_drop_replication_slot('pgcasbin'), pg_drop_replication_slot('partial');
drop publication pgcasbin, pgcasbin_model, pgcasbin_model_docs, pgcasbin_docs;
\c postgres
drop database replica;
drop database partial;
