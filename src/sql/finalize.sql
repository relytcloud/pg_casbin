-- Objects that depend on the tables and on pg_rbac's functions.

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

-- Rule change propagation: refreshes rbac.role_closure, then NOTIFY rbac_policy, '<model>'.
-- Statement triggers do not cascade to partitions, so create_model() attaches the same
-- set to rbac.rule_<model> and its leaves.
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
