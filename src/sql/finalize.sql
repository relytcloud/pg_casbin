-- Objects that depend on the tables and on pg_casbin's functions.

-- Rules of one type as JSON objects keyed by field name, in load order:
--   select p from casbin.get_policy('p', 'docs') p where p->>'sub' = 'alice';
--   select p from casbin.get_policy('p', 'docs') p where p @> '{"sub": "alice", "act": "read"}';
-- With constant arguments, the planner hook (pg_casbin in session_preload_libraries) turns
-- p->>'field' and p @> '{...}' into conditions on the rule table's columns.
create function casbin.get_policy(ptype text default 'p', model text default 'default')
  returns setof jsonb language sql stable
  as $$
    select pg_catalog.jsonb_object(f.names, (array[r.v0, r.v1, r.v2, r.v3, r.v4, r.v5])[1:cardinality(f.names)])
    from casbin.rule r,
         (select array(select jsonb_array_elements_text(m.compiled -> 'fields' -> get_policy.ptype)) as names
          from casbin.model m where m.name = get_policy.model) f
    where r.model = get_policy.model and r.ptype = get_policy.ptype
    order by r.id
  $$;

-- Role links of one role definition, keyed member, role[, dom]; see get_policy.
create function casbin.get_role(gtype text default 'g', model text default 'default')
  returns setof jsonb language sql stable
  as $$
    select pg_catalog.jsonb_object(f.names, (array[r.v0, r.v1, r.v2])[1:cardinality(f.names)])
    from casbin.rule r,
         (select array(select jsonb_array_elements_text(m.compiled -> 'fields' -> get_role.gtype)) as names
          from casbin.model m where m.name = get_role.model) f
    where r.model = get_role.model and r.ptype = get_role.gtype
    order by r.id
  $$;

-- Rule change propagation: refreshes casbin.role_closure, then NOTIFY casbin_policy, '<model>'.
-- Statement triggers do not cascade to partitions, so create_model() attaches the same
-- set to casbin.rule_<model> and its leaves.
create trigger rule_insert after insert on casbin.rule
  referencing new table as new_rows
  for each statement execute function casbin.rule_changed();
create trigger rule_update after update on casbin.rule
  referencing old table as old_rows new table as new_rows
  for each statement execute function casbin.rule_changed();
create trigger rule_delete after delete on casbin.rule
  referencing old table as old_rows
  for each statement execute function casbin.rule_changed();
create trigger rule_truncate after truncate on casbin.rule
  for each statement execute function casbin.rule_changed();

grant usage on schema casbin to public;
grant select on casbin.model to public;
revoke execute on function
  casbin.create_model(text, text, int, text), casbin.alter_model(text, text, int, text), casbin.drop_model(text),
  casbin.add_policy(text[], text, text), casbin.add_policies(text[], text, text),
  casbin.remove_policy(text[], text, text), casbin.remove_policies(text[], text, text),
  casbin.remove_filtered_policy(int, text[], text, text), casbin.update_policy(text[], text[], text, text),
  casbin.add_role(text[], text, text), casbin.add_roles(text[], text, text),
  casbin.remove_role(text[], text, text), casbin.remove_roles(text[], text, text),
  casbin.remove_filtered_role(int, text[], text, text), casbin.update_role(text[], text[], text, text)
  from public;
