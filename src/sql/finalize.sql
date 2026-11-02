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
  @extschema@.add_policy(text[], text, text), @extschema@.add_policies(text[], text, text),
  @extschema@.remove_policy(text[], text, text), @extschema@.remove_policies(text[], text, text),
  @extschema@.remove_filtered_policy(int, text[], text, text), @extschema@.update_policy(text[], text[], text, text),
  @extschema@.add_role(text[], text, text), @extschema@.add_roles(text[], text, text),
  @extschema@.remove_role(text[], text, text), @extschema@.remove_roles(text[], text, text),
  @extschema@.remove_filtered_role(int, text[], text, text), @extschema@.update_role(text[], text[], text, text)
  from public;
