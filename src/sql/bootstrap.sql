-- Catalog and rule storage, created before pg_casbin's functions.

create table casbin.model (
  name             text primary key check (name ~ '^[a-z][a-z0-9]*(_[a-z0-9]+)*$' and length(name) <= 32),
  conf             text not null,          -- verbatim Casbin model text (source of truth)
  compiled         jsonb not null,         -- derived from conf; rebuilt on extension upgrade
  compiler_version int not null,
  updated_at       timestamptz not null default now()
);
select pg_catalog.pg_extension_config_dump('casbin.model', '');

-- Casbin adapter layout plus a model column. create_model() adds partitions:
--   casbin.rule_<model>          for values in ('<model>'), partitioned by ptype
--   casbin.rule_<model>__<ptype> one leaf per p/g type in the model
-- Point a Casbin adapter at casbin.rule_<model>; its `model` column defaults to '<model>'.
create table casbin.rule (
  id    bigserial,
  model text not null,
  ptype text not null,
  v0    text not null default '',
  v1    text not null default '',
  v2    text not null default '',
  v3    text not null default '',
  v4    text not null default '',
  v5    text not null default '',
  primary key (model, ptype, id),
  unique (model, ptype, v0, v1, v2, v3, v4, v5)
) partition by list (model);
select pg_catalog.pg_extension_config_dump('casbin.rule_id_seq', '');

-- Transitive closure of each role definition (g, g2, ...), excluding self rows.
-- Maintained by triggers on casbin.rule. create_model() adds partitions:
--   casbin.role_closure_<model>          for values in ('<model>'), partitioned by gtype
--   casbin.role_closure_<model>__<gtype> one leaf per role definition
create table casbin.role_closure (
  model  text not null,
  gtype  text not null,
  dom    text not null default '',     -- '' for 2-arg role definitions
  member text not null,
  role   text not null,
  depth  int  not null check (depth >= 1),  -- shortest path; only paths up to max_hierarchy_level are stored
  primary key (model, gtype, dom, member, role)
) partition by list (model);
create index on casbin.role_closure (model, gtype, dom, role, member);

-- Level of each subject in role definition g (roots are 0), per domain, for models with
-- subjectPriority(p.eft) || deny: rules of deeper subjects take precedence, as in casbin-go.
-- Maintained together with casbin.role_closure.
create table casbin.subject_level (
  model text not null,
  dom   text not null,
  name  text not null,
  level int  not null,
  primary key (model, dom, name)
);
