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

-- Level of each subject in role definition g (roots are 0), per domain, for models with
-- subjectPriority(p.eft) || deny: rules of deeper subjects take precedence, as in casbin-go.
-- Maintained together with rbac.role_closure.
create table rbac.subject_level (
  model text not null,
  dom   text not null,
  name  text not null,
  level int  not null,
  primary key (model, dom, name)
);

------------------------------------------------------------------------------
-- Model management (security definer; execute revoked from public)
------------------------------------------------------------------------------

-- Parses and compiles conf; creates rule/closure partitions, indexes and triggers.
-- Matchers are parsed by casbin-rs and translated to SQL: `&&`, `||`, `!`, comparisons and `in`
-- on r/p fields and literals, role calls (g, g2, ...), keyMatch, and keyMatch2..5, regexMatch,
-- globMatch, ipMatch (via rbac.casbin_match); eval() and attribute access are rejected. Effects
-- some(allow), some(allow) && !some(deny), !some(deny), priority(p.eft) || deny and
-- subjectPriority(p.eft) || deny, ordered as in casbin-go (p.priority ascending, then subject
-- level descending, then load order). With no p rules, the matcher is evaluated once against an
-- all-empty rule, as Casbin does. Only policy type p is enforced; p2, p3, ... are stored.
-- Anything else is rejected here, including role-name matching functions and conditional role
-- links.
-- max_hierarchy_level: role links followed at most, as in casbin-go (default 10).
-- role_domain_wildcard: role links in this domain apply in every domain, like Casbin with a
-- keyMatch domain matching function and '*' links (default: none).
create function rbac.create_model(conf text, model text default 'default',
                                  max_hierarchy_level int default 10,
                                  role_domain_wildcard text default null) returns void
  language c volatile security definer
  as 'MODULE_PATHNAME', 'create_model_wrapper';

-- Recompiles; fails if stored rules use a ptype the new conf no longer defines.
create function rbac.alter_model(conf text, model text default 'default',
                                 max_hierarchy_level int default 10,
                                 role_domain_wildcard text default null) returns void
  language c volatile security definer
  as 'MODULE_PATHNAME', 'alter_model_wrapper';

-- Drops the model and all of its rules.
create function rbac.drop_model(model text) returns void
  language c volatile strict security definer
  as 'MODULE_PATHNAME', 'drop_model_wrapper';

------------------------------------------------------------------------------
-- Enforcement (callers need no privileges on rbac.rule)
------------------------------------------------------------------------------

-- Every model argument defaults to the model named 'default'. It is a literal, not a GUC,
-- so cached plans compiled against it cannot go stale when a session setting changes.

-- Planner support for enforce: selectivity, cost, rows, index conditions.
create function rbac.enforce_support(internal) returns internal
  language c strict
  as 'MODULE_PATHNAME', 'enforce_support_wrapper';

-- Casbin enforce(). request follows request_definition order; a NULL field yields false.
-- With a constant model, the planner hook inlines the model's decision expression instead
-- (see templates.expr in rbac.model), so the planner can join it with the rest of the query.
--   where rbac.enforce(array[$sub, ds.id, 'read'])
--   where rbac.enforce(array[$sub, $dom, ds.id, 'read'], 'docs')
create function rbac.enforce(request text[], model text default 'default') returns boolean
  language c stable parallel safe called on null input
  cost 1000
  support rbac.enforce_support
  as 'MODULE_PATHNAME', 'enforce_wrapper';

-- Casbin's built-in matching functions (keyMatch, keyMatch2..5, regexMatch, globMatch,
-- ipMatch), evaluated by casbin-rs; compiled matchers call it for non-native built-ins.
create function rbac.casbin_match(function text, key text, pattern text) returns boolean
  language c immutable strict parallel safe
  as 'MODULE_PATHNAME', 'casbin_match_wrapper';

------------------------------------------------------------------------------
-- Rule management, after Casbin's management API. Rules are text[] in definition order
-- (missing trailing fields are ''); role rules are [member, role] or [member, role, dom].
-- Writes run as the extension owner (execute revoked from public); reads need SELECT on
-- rbac.rule (rbac.role_closure for has_link).
------------------------------------------------------------------------------

-- Rules of one type as JSON objects keyed by field name, in load order:
--   select p from rbac.get_policy('p', 'docs') p where p->>'sub' = 'alice';
--   select p from rbac.get_policy('p', 'docs') p where p @> '{"sub": "alice", "act": "read"}';
-- With constant arguments, the planner hook (pg_rbac in session_preload_libraries) turns
-- p->>'field' and p @> '{...}' into conditions on the rule table's columns.
create function rbac.get_policy(ptype text default 'p', model text default 'default')
  returns setof jsonb language sql stable
  as $$
    select pg_catalog.jsonb_object(f.names, (array[r.v0, r.v1, r.v2, r.v3, r.v4, r.v5])[1:cardinality(f.names)])
    from rbac.rule r,
         (select array(select jsonb_array_elements_text(m.compiled -> 'fields' -> get_policy.ptype)) as names
          from rbac.model m where m.name = get_policy.model) f
    where r.model = get_policy.model and r.ptype = get_policy.ptype
    order by r.id
  $$;

-- Role links of one role definition, keyed member, role[, dom]; see get_policy.
create function rbac.get_role(gtype text default 'g', model text default 'default')
  returns setof jsonb language sql stable
  as $$
    select pg_catalog.jsonb_object(f.names, (array[r.v0, r.v1, r.v2])[1:cardinality(f.names)])
    from rbac.rule r,
         (select array(select jsonb_array_elements_text(m.compiled -> 'fields' -> get_role.gtype)) as names
          from rbac.model m where m.name = get_role.model) f
    where r.model = get_role.model and r.ptype = get_role.gtype
    order by r.id
  $$;

-- AddPolicy / AddPolicies: false (and nothing added) if any rule already exists.
-- rules is text[][] with one rule per row.
create function rbac.add_policy(rule text[], ptype text default 'p', model text default 'default')
  returns boolean language c volatile strict security definer
  as 'MODULE_PATHNAME', 'add_policy_wrapper';
create function rbac.add_policies(rules text[], ptype text default 'p', model text default 'default')
  returns boolean language c volatile strict security definer
  as 'MODULE_PATHNAME', 'add_policies_wrapper';

-- RemovePolicy / RemovePolicies: false (and nothing removed) if any rule does not exist.
create function rbac.remove_policy(rule text[], ptype text default 'p', model text default 'default')
  returns boolean language c volatile strict security definer
  as 'MODULE_PATHNAME', 'remove_policy_wrapper';
create function rbac.remove_policies(rules text[], ptype text default 'p', model text default 'default')
  returns boolean language c volatile strict security definer
  as 'MODULE_PATHNAME', 'remove_policies_wrapper';

-- RemoveFilteredPolicy: removes rules whose fields from field_index (0-based) on equal
-- field_values; '' matches any value. True if any rule was removed.
create function rbac.remove_filtered_policy(field_index int, field_values text[],
                                            ptype text default 'p', model text default 'default')
  returns boolean language c volatile strict security definer
  as 'MODULE_PATHNAME', 'remove_filtered_policy_wrapper';

-- UpdatePolicy: false if old_rule does not exist or new_rule already does.
create function rbac.update_policy(old_rule text[], new_rule text[],
                                   ptype text default 'p', model text default 'default')
  returns boolean language c volatile strict security definer
  as 'MODULE_PATHNAME', 'update_policy_wrapper';

-- HasPolicy.
create function rbac.has_policy(rule text[], ptype text default 'p', model text default 'default')
  returns boolean language c stable strict
  as 'MODULE_PATHNAME', 'has_policy_wrapper';

-- The same for role links (Casbin's grouping policies).
create function rbac.add_role(rule text[], gtype text default 'g', model text default 'default')
  returns boolean language c volatile strict security definer
  as 'MODULE_PATHNAME', 'add_role_wrapper';
create function rbac.add_roles(rules text[], gtype text default 'g', model text default 'default')
  returns boolean language c volatile strict security definer
  as 'MODULE_PATHNAME', 'add_roles_wrapper';
create function rbac.remove_role(rule text[], gtype text default 'g', model text default 'default')
  returns boolean language c volatile strict security definer
  as 'MODULE_PATHNAME', 'remove_role_wrapper';
create function rbac.remove_roles(rules text[], gtype text default 'g', model text default 'default')
  returns boolean language c volatile strict security definer
  as 'MODULE_PATHNAME', 'remove_roles_wrapper';
create function rbac.remove_filtered_role(field_index int, field_values text[],
                                          gtype text default 'g', model text default 'default')
  returns boolean language c volatile strict security definer
  as 'MODULE_PATHNAME', 'remove_filtered_role_wrapper';
create function rbac.update_role(old_rule text[], new_rule text[],
                                 gtype text default 'g', model text default 'default')
  returns boolean language c volatile strict security definer
  as 'MODULE_PATHNAME', 'update_role_wrapper';
create function rbac.has_role(rule text[], gtype text default 'g', model text default 'default')
  returns boolean language c stable strict
  as 'MODULE_PATHNAME', 'has_role_wrapper';

-- HasLink: member reaches role directly or through other roles (in domain dom).
--   select p from rbac.get_policy('p', 'docs') p where rbac.has_link('alice', p->>'sub', model => 'docs');
create function rbac.has_link(member text, role text, dom text default '', gtype text default 'g',
                              model text default 'default')
  returns boolean language c stable strict
  as 'MODULE_PATHNAME', 'has_link_wrapper';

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
  rbac.add_policy(text[], text, text), rbac.add_policies(text[], text, text),
  rbac.remove_policy(text[], text, text), rbac.remove_policies(text[], text, text),
  rbac.remove_filtered_policy(int, text[], text, text), rbac.update_policy(text[], text[], text, text),
  rbac.add_role(text[], text, text), rbac.add_roles(text[], text, text),
  rbac.remove_role(text[], text, text), rbac.remove_roles(text[], text, text),
  rbac.remove_filtered_role(int, text[], text, text), rbac.update_role(text[], text[], text, text)
  from public;
