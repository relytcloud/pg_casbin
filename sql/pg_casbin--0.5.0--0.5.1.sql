-- 0.5.1 decides a check by its field's default decision: inlined enforce reads it, and the values
-- decided otherwise, from _default_decision() and _exceptions().
create function @extschema@._exceptions(
  model text, context text[], field int, request text[], prefix text, max bigint
) returns jsonb
  stable parallel safe strict language c as 'MODULE_PATHNAME', 'exceptions_wrapper';
create function @extschema@._default_decision(
  model text, context text[], field int, request text[], prefix text
) returns bool
  stable parallel safe strict language c as 'MODULE_PATHNAME', 'default_decision_wrapper';

-- 0.5.1 also indexes the rules whose keyMatch pattern has a `*`, for new models; refresh_model
-- creates the index for an existing one.

-- 0.5.1 lists candidates as an array only.
drop function @extschema@._candidates(text, text[], int, jsonb, text, bigint);
drop function @extschema@._candidates_support(internal);

-- 0.5.1 removes usage_guide(), deprecated since 0.4.1 for guide().
drop function @extschema@.usage_guide();

-- 0.5.1 gives the rule tables to pgcasbin_admin, whose members add indexes, columns and
-- constraints to them as to their own tables, and works as new role pgcasbin_owner, which owns
-- what only pg_casbin writes: the catalog and the derived tables.
do $$
begin
  if pg_catalog.to_regrole('pgcasbin_owner') is null then
    create role pgcasbin_owner nologin in role pgcasbin_admin;
  end if;
end
$$;
alter table @extschema@.model owner to pgcasbin_owner;
grant create on schema @extschema@ to pgcasbin_admin;
do $$
declare
  owner_stmt text;
begin
  for owner_stmt in
    with model_table as (
      select c.oid, c.relname
      from @extschema@.model m
        cross join lateral @extschema@.model_tables(m.name) t(oid)
        join pg_catalog.pg_class c on c.oid = t.oid
    )
    select pg_catalog.format('alter table %s owner to %I', oid::pg_catalog.regclass,
      case when relname like 'rule\_%' then 'pgcasbin_admin' else 'pgcasbin_owner' end)
    from model_table
    union all
    select pg_catalog.format('alter statistics %s.%I owner to pgcasbin_owner',
      s.stxnamespace::pg_catalog.regnamespace, s.stxname)
    from pg_catalog.pg_statistic_ext s join model_table t on t.oid = s.stxrelid
    union all
    select pg_catalog.format('alter view @extschema@.%I owner to pgcasbin_owner', 'rule_' || name)
    from @extschema@.model
    union all
    select 'alter view @extschema@.rule owner to pgcasbin_owner'
    where pg_catalog.to_regclass('@extschema@.rule') is not null
  loop
    execute owner_stmt;
  end loop;
end
$$;

comment on function @extschema@.create_model(text, text, int, text) is
'create_model(conf, model => ''default'', max_hierarchy_level => 10, role_domain_wildcard => NULL): registers a Casbin model (.conf text) under a name of up to 32 lowercase letters, digits and single underscores, and creates its rule tables pgcasbin.rule_<model>__<ptype>, with a column per field and the column definitions of a #[pg_casbin.extra_columns] comment line after the definition (after a role definition, a #[pg_casbin.constraints] tree line makes its links a tree, and a #[pg_casbin.hints] line gives hints: leafy, most of its nodes are never roles, so that its closure keeps rows of roles only; deep, for a tree, keeping a path per node in place of closure rows), and view pgcasbin.rule_<model>. Raises an error naming any unsupported feature. max_hierarchy_level: role links followed at most. role_domain_wildcard: role links in this domain apply in every domain. Role pgcasbin_admin owns the rule tables, so its members add indexes, columns and constraints to them as to their own tables; roles pgcasbin_reader (SELECT) and pgcasbin_writer (writes of rule tables) are granted the tables. Needs role pgcasbin_admin.';
