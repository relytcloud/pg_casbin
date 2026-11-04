-- Objects that depend on the tables and on pg_casbin's functions.

-- Rules of one type as JSON objects keyed by field name, in load order:
--   select p from @extschema@.get_policy('p', 'docs') p where p->>'sub' = 'alice';
--   select p from @extschema@.get_policy('p', 'docs') p where p @> '{"sub": "alice", "act": "read"}';
-- With constant arguments, the planner hook (pg_casbin in session_preload_libraries) turns
-- p->>'field' and p @> '{...}' into conditions on the rule table's columns.
create function @extschema@.get_policy(ptype text default 'p', model text default 'default')
  returns setof jsonb language sql stable
  as $$
    select pg_catalog.jsonb_object(f.names, (array[r.v0, r.v1, r.v2, r.v3, r.v4, r.v5])[1:cardinality(f.names)])
    from @extschema@.rule r, (select @extschema@.field_names(get_policy.ptype, get_policy.model) as names) f
    where r.model = get_policy.model and r.ptype = get_policy.ptype
    order by r.id
  $$;

-- Role links of one role definition, keyed member, role[, dom]; see get_policy.
create function @extschema@.get_role(gtype text default 'g', model text default 'default')
  returns setof jsonb language sql stable
  as $$
    select pg_catalog.jsonb_object(f.names, (array[r.v0, r.v1, r.v2])[1:cardinality(f.names)])
    from @extschema@.rule r, (select @extschema@.field_names(get_role.gtype, get_role.model) as names) f
    where r.model = get_role.model and r.ptype = get_role.gtype
    order by r.id
  $$;

-- Rule change propagation: refreshes @extschema@.role_closure, then NOTIFY casbin_policy, '<model>'.
-- Statement triggers do not cascade to partitions, so create_model() attaches the same
-- set to @extschema@.rule_<model> and its leaves.
create trigger rule_insert after insert on @extschema@.rule
  referencing new table as new_rows
  for each statement execute function @extschema@.rule_changed();
create trigger rule_update after update on @extschema@.rule
  referencing old table as old_rows new table as new_rows
  for each statement execute function @extschema@.rule_changed();
create trigger rule_delete after delete on @extschema@.rule
  referencing old table as old_rows
  for each statement execute function @extschema@.rule_changed();
create trigger rule_truncate after truncate on @extschema@.rule
  for each statement execute function @extschema@.rule_changed();

grant usage on schema @extschema@ to public;
grant select on @extschema@.model to public;
revoke execute on function
  @extschema@.create_model(text, text, int, text), @extschema@.drop_model(text),
  @extschema@.refresh_model(text),
  @extschema@.add_policy(text[], text, text), @extschema@.add_policies(text[], text, text),
  @extschema@.remove_policy(text[], text, text), @extschema@.remove_policies(text[], text, text),
  @extschema@.remove_filtered_policy(int, text[], text, text), @extschema@.update_policy(text[], text[], text, text),
  @extschema@.add_role(text[], text, text), @extschema@.add_roles(text[], text, text),
  @extschema@.remove_role(text[], text, text), @extschema@.remove_roles(text[], text, text),
  @extschema@.remove_filtered_role(int, text[], text, text), @extschema@.update_role(text[], text[], text, text)
  from public;

-- Reference for each object, shown by \df+ / \dt+ and obj_description(); docs/usage.md is the overview.
comment on function @extschema@.usage_guide() is
'Returns the pg_casbin usage guide (markdown). Per-function details are these comments: \df+ pgcasbin.*';

comment on function @extschema@.create_model(text, text, int, text) is
'create_model(conf, model => ''default'', max_hierarchy_level => 10, role_domain_wildcard => NULL): registers a Casbin model (.conf text) under a name of up to 32 lowercase letters, digits and single underscores. Raises an error naming any unsupported feature. max_hierarchy_level: role links followed at most. role_domain_wildcard: role links in this domain apply in every domain. Superuser or granted.';
comment on function @extschema@.drop_model(text) is
'drop_model(model): drops a model and all of its rules. Re-create a model to change it. Superuser or granted.';
comment on function @extschema@.refresh_model(text) is
'refresh_model(model): recompiles a model from its stored conf with the installed pg_casbin, re-creates its indexes and rebuilds its role closures; rules are kept. Run by extension upgrades. Superuser or granted.';

comment on function @extschema@.enforce(text[], text, text, text, text, text, text) is
'enforce(request text[], model => ''default'', context => '''', r, p, e, m => '''') returns bool: true if the model allows the request, given in request_definition order: enforce(array[''alice'', d.id, ''read''], ''docs''). Like Casbin''s enforce contexts, the request is checked with definitions r<context>, p<context>, e<context> and m<context>; r, p, e or m name one of them instead: enforce(req, ''docs'', ''2'', e => ''e''). False if any argument is NULL; an error if the field count differs from the request definition, a definition does not exist, or the matcher reads fields of definitions outside the context. With literal model and context arguments, the planner inlines it into joins with the rule tables; otherwise it runs per row and a NOTICE says so.';

comment on function @extschema@.add_policy(text[], text, text) is
'add_policy(rule text[], ptype => ''p'', model => ''default''): Casbin AddPolicy. Fields in policy_definition order; missing trailing fields are ''''. False if the rule already exists. Superuser or granted.';
comment on function @extschema@.add_policies(text[], text, text) is
'add_policies(rules text[][], ptype => ''p'', model => ''default''): Casbin AddPolicies. False, and nothing added, if any rule already exists. Superuser or granted.';
comment on function @extschema@.remove_policy(text[], text, text) is
'remove_policy(rule text[], ptype => ''p'', model => ''default''): Casbin RemovePolicy. False if the rule does not exist. Superuser or granted.';
comment on function @extschema@.remove_policies(text[], text, text) is
'remove_policies(rules text[][], ptype => ''p'', model => ''default''): Casbin RemovePolicies. False, and nothing removed, if any rule does not exist. Superuser or granted.';
comment on function @extschema@.remove_filtered_policy(int, text[], text, text) is
'remove_filtered_policy(field_index, field_values text[], ptype => ''p'', model => ''default''): Casbin RemoveFilteredPolicy. Removes rules whose fields from field_index (0-based) equal field_values; '''' matches any value. True if any rule was removed. Superuser or granted.';
comment on function @extschema@.update_policy(text[], text[], text, text) is
'update_policy(old_rule text[], new_rule text[], ptype => ''p'', model => ''default''): Casbin UpdatePolicy. False if old_rule does not exist or new_rule already does. Superuser or granted.';
comment on function @extschema@.has_policy(text[], text, text) is
'has_policy(rule text[], ptype => ''p'', model => ''default''): Casbin HasPolicy. Needs SELECT on pgcasbin.rule.';
comment on function @extschema@.get_policy(text, text) is
'get_policy(ptype => ''p'', model => ''default'') returns setof jsonb: Casbin GetPolicy, one object per rule keyed by field name, in insertion order. Filters p->>''field'' = ... and p @> ''{...}'' use the rule indexes. Needs SELECT on pgcasbin.rule.';

comment on function @extschema@.add_role(text[], text, text) is
'add_role(rule text[], gtype => ''g'', model => ''default''): Casbin AddGroupingPolicy. rule is [member, role] or [member, role, domain]. False if the link already exists. Superuser or granted.';
comment on function @extschema@.add_roles(text[], text, text) is
'add_roles(rules text[][], gtype => ''g'', model => ''default''): Casbin AddGroupingPolicies. False, and nothing added, if any link already exists. Superuser or granted.';
comment on function @extschema@.remove_role(text[], text, text) is
'remove_role(rule text[], gtype => ''g'', model => ''default''): Casbin RemoveGroupingPolicy. False if the link does not exist. Superuser or granted.';
comment on function @extschema@.remove_roles(text[], text, text) is
'remove_roles(rules text[][], gtype => ''g'', model => ''default''): Casbin RemoveGroupingPolicies. False, and nothing removed, if any link does not exist. Superuser or granted.';
comment on function @extschema@.remove_filtered_role(int, text[], text, text) is
'remove_filtered_role(field_index, field_values text[], gtype => ''g'', model => ''default''): Casbin RemoveFilteredGroupingPolicy. Fields are member, role[, domain]; '''' matches any value. True if any link was removed. Superuser or granted.';
comment on function @extschema@.update_role(text[], text[], text, text) is
'update_role(old_rule text[], new_rule text[], gtype => ''g'', model => ''default''): Casbin UpdateGroupingPolicy. False if old_rule does not exist or new_rule already does. Superuser or granted.';
comment on function @extschema@.has_role(text[], text, text) is
'has_role(rule text[], gtype => ''g'', model => ''default''): Casbin HasGroupingPolicy, a direct link only (see has_link). Needs SELECT on pgcasbin.rule.';
comment on function @extschema@.has_link(text, text, text, text, text) is
'has_link(member, role, dom => '''', gtype => ''g'', model => ''default''): Casbin HasLink. True if member reaches role directly or through other roles, in domain dom, up to max_hierarchy_level links. Needs SELECT on pgcasbin.role_closure.';
comment on function @extschema@.get_role(text, text) is
'get_role(gtype => ''g'', model => ''default'') returns setof jsonb: Casbin GetGroupingPolicy, one object per link keyed member, role[, dom]. Filters r->>''field'' = ... and r @> ''{...}'' use the rule indexes. Needs SELECT on pgcasbin.rule.';
comment on function @extschema@.field_names(text, text) is
'field_names(ptype, model => ''default'') returns text[]: field names of a rule type in column order; NULL if the model or type does not exist.';

comment on function @extschema@.key_match(text, text) is 'Casbin keyMatch(key, pattern): * matches any suffix, e.g. /foo/* matches /foo/bar.';
comment on function @extschema@.key_match2(text, text) is 'Casbin keyMatch2(key, pattern): * and :name segments, e.g. /res/:id.';
comment on function @extschema@.key_match3(text, text) is 'Casbin keyMatch3(key, pattern): * and {name} segments, e.g. /res/{id}.';
comment on function @extschema@.key_match4(text, text) is 'Casbin keyMatch4(key, pattern): like keyMatch3; repeated {name} must match equal values.';
comment on function @extschema@.key_match5(text, text) is 'Casbin keyMatch5(key, pattern): like keyMatch3, ignoring a query string in key.';
comment on function @extschema@.regex_match(text, text) is 'Casbin regexMatch(key, pattern): pattern is a regular expression; an invalid one is an error.';
comment on function @extschema@.glob_match(text, text) is 'Casbin globMatch(key, pattern): shell glob pattern.';
comment on function @extschema@.ip_match(text, text) is 'Casbin ipMatch(ip, network): ip is in the CIDR network (or equals the address).';

comment on table @extschema@.model is 'Registered Casbin models: name and .conf text. Managed by create_model/drop_model.';
comment on table @extschema@.rule is
'All rules, partitioned per model as pgcasbin.rule_<model> with Casbin adapter columns ptype, v0..v5. Direct writes are allowed; triggers keep role closures current and NOTIFY casbin_policy, ''<model>''.';
comment on table @extschema@.role_closure is 'Transitive role links per model and role definition; maintained by triggers.';
