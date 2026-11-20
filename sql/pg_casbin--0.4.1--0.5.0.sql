-- 0.5.0 adds roles to grant to users, each a member of the one before: pgcasbin_reader reads every
-- model's rules and derived tables, pgcasbin_writer writes the rule tables, and pgcasbin_admin
-- manages models. Roles are shared by the databases of a cluster, so they may exist already.
do $$
begin
  if pg_catalog.to_regrole('pgcasbin_reader') is null then
    create role pgcasbin_reader nologin;
  end if;
  if pg_catalog.to_regrole('pgcasbin_writer') is null then
    create role pgcasbin_writer nologin in role pgcasbin_reader;
  end if;
  if pg_catalog.to_regrole('pgcasbin_admin') is null then
    create role pgcasbin_admin nologin in role pgcasbin_writer;
  end if;
end
$$;
grant execute on function
  @extschema@.create_model(text, text, int, text), @extschema@.drop_model(text),
  @extschema@.refresh_model(text)
  to pgcasbin_admin;

-- Existing models' tables and views are granted as create_model grants those of new ones.
do $$
declare
  model_name text;
  model_table regclass;
begin
  for model_name in select name from @extschema@.model loop
    execute pg_catalog.format(
      'grant select on @extschema@.%I, @extschema@.rule to pgcasbin_reader', 'rule_' || model_name);
    for model_table in select @extschema@.model_tables(model_name) loop
      execute pg_catalog.format('grant select on %s to pgcasbin_reader', model_table);
      if (select relname like 'rule\_%' from pg_catalog.pg_class where oid = model_table) then
        execute pg_catalog.format(
          'grant insert, update, delete, truncate on %s to pgcasbin_writer', model_table);
      end if;
    end loop;
  end loop;
end
$$;

comment on function @extschema@.create_model(text, text, int, text) is
'create_model(conf, model => ''default'', max_hierarchy_level => 10, role_domain_wildcard => NULL): registers a Casbin model (.conf text) under a name of up to 32 lowercase letters, digits and single underscores, and creates its rule tables pgcasbin.rule_<model>__<ptype>, with a column per field and the column definitions of a #[pg_casbin.extra_columns] comment line after the definition (after a role definition, a #[pg_casbin.constraints] tree line makes its links a tree, and a #[pg_casbin.hints] line gives hints: leafy, most of its nodes are never roles, so that its closure keeps rows of roles only; deep, for a tree, keeping a path per node in place of closure rows), and view pgcasbin.rule_<model>. Raises an error naming any unsupported feature. max_hierarchy_level: role links followed at most. role_domain_wildcard: role links in this domain apply in every domain. Grants the tables to roles pgcasbin_reader (SELECT) and pgcasbin_writer (writes of rule tables). Needs role pgcasbin_admin.';
comment on function @extschema@.drop_model(text) is
'drop_model(model): drops a model with its rule tables and view. Re-create a model to change it. Needs role pgcasbin_admin.';
comment on function @extschema@.refresh_model(text) is
'refresh_model(model): recompiles a model from its stored conf with the installed pg_casbin, re-creates its views and suggested indexes (named <table>_casbin<n>) and rebuilds its role closures; rules are kept. Grants the tables to roles pgcasbin_reader and pgcasbin_writer again. Run by extension upgrades. Needs role pgcasbin_admin.';
comment on function @extschema@.has_link(text, text, text, text, text) is
'has_link(member, role, dom => '''', gtype => ''g'', model => ''default''): Casbin HasLink. True if member reaches role directly or through other roles, in domain dom, up to max_hierarchy_level links. Needs SELECT on pgcasbin._role_closure_<model>__<gtype>, for a deep tree on pgcasbin._role_path_<model>__<gtype> instead, and for a leafy role definition on pgcasbin.rule_<model>__<gtype>; role pgcasbin_reader has them.';

-- Role links with a domain are keyed by member, domain and role; their indexes are rebuilt.
create function @extschema@.rekey_role_links_0_4_to_0_5(model text) returns void
  language c as 'MODULE_PATHNAME', 'rekey_role_links_0_4_to_0_5_wrapper';
select @extschema@.rekey_role_links_0_4_to_0_5(name) from @extschema@.model order by name;
drop function @extschema@.rekey_role_links_0_4_to_0_5(text);
