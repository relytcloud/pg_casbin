-- pg_rbac 1.0.0: Casbin-compatible authorization pushed down into Postgres.
-- GUC: rbac.rewrite (bool, default on) -- planner hook rewrites rbac.enforce() into semi/anti-joins.

\echo Use "CREATE EXTENSION pg_rbac" to load this file. \quit

------------------------------------------------------------------------------
-- Catalog
------------------------------------------------------------------------------

create table rbac.model (
  name             text primary key check (name ~ '^[a-z][a-z0-9]*(_[a-z0-9]+)*$' and length(name) <= 32),
  conf             text not null,          -- verbatim Casbin model text (source of truth)
  compiled         jsonb not null,         -- derived from conf; rebuilt on extension upgrade
  compiler_version int not null,
  updated_at       timestamptz not null default now()
);
select pg_catalog.pg_extension_config_dump('rbac.model', '');

-- Casbin adapter layout plus a model column. create_model() adds partitions:
--   rbac.rule_<model>          for values in ('<model>'), partitioned by ptype
--   rbac.rule_<model>__<ptype> one leaf per p/g type in the model
-- Point a Casbin adapter at rbac.rule_<model>; its `model` column defaults to '<model>'.
create table rbac.rule (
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
select pg_catalog.pg_extension_config_dump('rbac.rule_id_seq', '');

-- Transitive closure of each role definition (g, g2, ...), excluding self rows.
-- Maintained by triggers on rbac.rule. create_model() adds partitions:
--   rbac.role_closure_<model>          for values in ('<model>'), partitioned by gtype
--   rbac.role_closure_<model>__<gtype> one leaf per role definition
create table rbac.role_closure (
  model  text not null,
  gtype  text not null,
  dom    text not null default '',     -- '' for 2-arg role definitions
  member text not null,
  role   text not null,
  depth  int  not null check (depth >= 1),  -- shortest path; only paths up to max_hierarchy_level are stored
  primary key (model, gtype, dom, member, role)
) partition by list (model);
create index on rbac.role_closure (model, gtype, dom, role, member);

------------------------------------------------------------------------------
-- Model management (security definer; execute revoked from public)
------------------------------------------------------------------------------

-- Parses and compiles conf; creates rule/closure partitions, indexes and triggers.
-- Supported in 1.0: matchers built from `&&`, `||`, parentheses, `==` on r/p fields and string
-- literals, keyMatch(), and g-style calls with 2 or 3 (domain) args on either side; effects
-- some(allow), some(allow) && !some(deny), and priority(p.eft) || deny (lowest p.priority wins,
-- as in casbin-go). Only policy type p is enforced; p2, p3, ... are stored. Anything else is
-- rejected here, including role-name matching functions and conditional role links.
-- max_hierarchy_level: role links followed at most, as in casbin-go (default 10).
-- role_domain_wildcard: role links in this domain apply in every domain, like Casbin with a
-- keyMatch domain matching function and '*' links (default: none).
create function rbac.create_model(conf text, name text default 'default',
                                  max_hierarchy_level int default 10,
                                  role_domain_wildcard text default null) returns void
  language c volatile security definer
  as 'MODULE_PATHNAME', 'create_model_wrapper';

-- Recompiles; fails if stored rules use a ptype the new conf no longer defines.
create function rbac.alter_model(conf text, name text default 'default',
                                 max_hierarchy_level int default 10,
                                 role_domain_wildcard text default null) returns void
  language c volatile security definer
  as 'MODULE_PATHNAME', 'alter_model_wrapper';

-- Drops the model and all of its rules.
create function rbac.drop_model(name text) returns void
  language c volatile strict security definer
  as 'MODULE_PATHNAME', 'drop_model_wrapper';

------------------------------------------------------------------------------
-- Enforcement (callers need no privileges on rbac.rule)
------------------------------------------------------------------------------

-- Every model argument defaults to the model named 'default'. It is a literal, not a GUC,
-- so cached plans compiled against it cannot go stale when a session setting changes.

-- Planner support for enforce/enforce_set: selectivity, cost, rows, index conditions.
create function rbac.enforce_support(internal) returns internal
  language c strict
  as 'MODULE_PATHNAME', 'enforce_support_wrapper';

-- Casbin enforce(). request follows request_definition order; a NULL field yields false.
--   where rbac.enforce(array[$sub, ds.id, 'read'])
--   where rbac.enforce(array[$sub, $dom, ds.id, 'read'], 'docs')
create function rbac.enforce(request text[], model text default 'default') returns boolean
  language c stable parallel safe called on null input
  support rbac.enforce_support
  as 'MODULE_PATHNAME', 'enforce_wrapper';

-- Set form: exactly one request field is NULL; returns the distinct values of that
-- field for which enforce() is true. Errors if that field is used by a pattern matcher.
--   where ds.id in (select rbac.enforce_set(array[$sub, null, 'read']))
create function rbac.enforce_set(request text[], model text default 'default') returns setof text
  language c stable parallel safe called on null input
  support rbac.enforce_support
  as 'MODULE_PATHNAME', 'enforce_set_wrapper';

-- sub plus every role it reaches through role definition gtype (in domain dom).
create function rbac.principals(sub text, dom text default '', model text default 'default',
                                gtype text default 'g')
  returns text[]
  language c stable parallel safe strict
  as 'MODULE_PATHNAME', 'principals_wrapper';

------------------------------------------------------------------------------
-- Policy import/export in Casbin CSV format (plain DML on rbac.rule also works)
------------------------------------------------------------------------------

-- mode: 'merge' adds missing rules; 'replace' also removes rules absent from policy.
create function rbac.load_policy(policy text, model text default 'default',
                                 mode text default 'merge', dry_run boolean default false)
  returns table (ptype text, added bigint, removed bigint, unchanged bigint)
  language c volatile strict security definer
  as 'MODULE_PATHNAME', 'load_policy_wrapper';

create function rbac.export_policy(model text default 'default') returns text
  language c stable strict security definer
  as 'MODULE_PATHNAME', 'export_policy_wrapper';

------------------------------------------------------------------------------
-- Rule change propagation: refreshes rbac.role_closure, then NOTIFY rbac_policy, '<model>'.
-- Statement triggers do not cascade to partitions, so create_model() attaches the same
-- set to rbac.rule_<model> and its leaves.
------------------------------------------------------------------------------

create function rbac.rule_changed() returns trigger
  language c
  as 'MODULE_PATHNAME', 'rule_changed_wrapper';

create trigger rule_insert after insert on rbac.rule
  referencing new table as new_rows
  for each statement execute function rbac.rule_changed();
create trigger rule_update after update on rbac.rule
  referencing old table as old_rows new table as new_rows
  for each statement execute function rbac.rule_changed();
create trigger rule_delete after delete on rbac.rule
  referencing old table as old_rows
  for each statement execute function rbac.rule_changed();
create trigger rule_truncate after truncate on rbac.rule
  for each statement execute function rbac.rule_changed();

------------------------------------------------------------------------------
-- Privileges
------------------------------------------------------------------------------

grant usage on schema rbac to public;
grant select on rbac.model to public;
revoke execute on function
  rbac.create_model(text, text, int, text), rbac.alter_model(text, text, int, text), rbac.drop_model(text),
  rbac.load_policy(text, text, text, boolean), rbac.export_policy(text)
  from public;
