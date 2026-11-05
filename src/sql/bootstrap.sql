-- Catalog and rule storage, created before pg_casbin's functions.

create table @extschema@.model (
  name       text primary key check (name ~ '^[a-z][a-z0-9]*(_[a-z0-9]+)*$' and length(name) <= 32),
  conf       text not null,                -- verbatim Casbin model text, compiled on first use
  options    jsonb not null default '{}',  -- create_model's options; unset ones take defaults
  updated_at timestamptz not null default now()
);
select pg_catalog.pg_extension_config_dump('@extschema@.model', '');

-- Casbin adapter layout plus a model column. create_model() adds partitions:
--   @extschema@.rule_<model>          for values in ('<model>'), partitioned by ptype
--   @extschema@.rule_<model>__<ptype> one leaf per p/g type in the model
-- Point a Casbin adapter at @extschema@.rule_<model>; its `model` column defaults to '<model>'.
create table @extschema@.rule (
  id    bigserial,                     -- insertion order: priority ties, get_policy order
  model text not null,
  ptype text not null,
  v0    text not null default '',
  v1    text not null default '',
  v2    text not null default '',
  v3    text not null default '',
  v4    text not null default '',
  v5    text not null default '',
  primary key (model, ptype, v0, v1, v2, v3, v4, v5)
) partition by list (model);
select pg_catalog.pg_extension_config_dump('@extschema@.rule_id_seq', '');

-- Transitive closure of each role definition (g, g2, ...). Self rows (member = role, depth 0, dom
-- '') are kept only for the values of rule fields that matchers compare with request fields in
-- role calls, which checks join; they hold in every domain.
-- Maintained by triggers on @extschema@.rule. create_model() adds partitions:
--   @extschema@.role_closure_<model>          for values in ('<model>'), partitioned by gtype
--   @extschema@.role_closure_<model>__<gtype> one leaf per role definition
create table @extschema@.role_closure (
  model  text not null,
  gtype  text not null,
  dom    text not null default '',     -- '' for 2-arg role definitions
  member text not null,
  role   text not null,
  depth  int  not null check (depth >= 0),  -- shortest path; only paths up to max_hierarchy_level are stored
  primary key (model, gtype, dom, member, role)
) partition by list (model);
create index on @extschema@.role_closure (model, gtype, dom, role, member);

-- Level of each subject in role definition g (roots are 0), per domain, for models with
-- subjectPriority(p.eft) || deny: rules of deeper subjects take precedence, as in casbin-go.
-- Maintained together with @extschema@.role_closure. create_model() adds partition
-- @extschema@.subject_level_<model> for values in ('<model>').
create table @extschema@.subject_level (
  model text not null,
  dom   text not null,
  name  text not null,
  level int  not null,
  primary key (model, dom, name)
) partition by list (model);

-- One row per node and domain ('' without one) of each role definition, locked by closure updates
-- so that only updates touching the same nodes of the same domain wait for each other: FOR UPDATE
-- on those whose closure rows they rewrite, FOR KEY SHARE on those whose closure rows they reuse.
-- Rows are added when first locked.
-- create_model() adds partitions like those of @extschema@.role_closure:
--   @extschema@.role_node_<model>          for values in ('<model>'), partitioned by gtype
--   @extschema@.role_node_<model>__<gtype> one leaf per role definition
create table @extschema@.role_node (
  model  text not null,
  gtype  text not null,
  dom    text not null,
  member text not null,
  primary key (model, gtype, dom, member)
) partition by list (model);
