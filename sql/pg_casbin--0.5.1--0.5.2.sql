-- 0.5.2 changes how checks are inlined into queries, and adds the #[pg_casbin.hints] req(..)
-- directive for request definitions and alter_model, which subscribers follow when the row of a
-- replicated model changes.
create function @extschema@.alter_model(conf text, model text default 'default',
    max_hierarchy_level int default null, role_domain_wildcard text default null) returns void
  volatile security definer language c as 'MODULE_PATHNAME', 'alter_model_wrapper';
revoke execute on function @extschema@.alter_model(text, text, int, text) from public;
grant execute on function @extschema@.alter_model(text, text, int, text) to pgcasbin_admin;
drop trigger model_changed on @extschema@.model;
create trigger model_changed after insert or update or delete on @extschema@.model
  for each row execute function @extschema@._model_changed();
alter table @extschema@.model enable replica trigger model_changed;
comment on table @extschema@.model is 'Registered Casbin models: name and .conf text. Managed by create_model/alter_model/drop_model.';
comment on function @extschema@.drop_model(text) is
'drop_model(model): drops a model with its rule tables and view. Needs role pgcasbin_admin.';
comment on function @extschema@.alter_model(text, text, int, text) is
'alter_model(conf, model => ''default'', max_hierarchy_level => NULL, role_domain_wildcard => NULL): changes a model''s config and options, keeping its rules; NULL keeps what is stored, and role_domain_wildcard '''' removes the wildcard domain. Request definitions, policy effects and matchers may be added, changed and dropped, as may the #[pg_casbin.hints] of request definitions, and constraint tree and hint leafy of role definitions; policy and role definitions may be added (p2, g2, ...), which creates their tables. The policy and role definitions there are, their extra columns and hint deep must stay as they are: an error names the first that would change. Re-creates the suggested indexes, and rebuilds the role closures the change affects. Adding constraint tree fails if the links break it. Needs role pgcasbin_admin.';
comment on function @extschema@.create_model(text, text, int, text) is
'create_model(conf, model => ''default'', max_hierarchy_level => 10, role_domain_wildcard => NULL): registers a Casbin model (.conf text) under a name of up to 32 lowercase letters, digits and single underscores, and creates its rule tables pgcasbin.rule_<model>__<ptype>, with a column per field and the column definitions of a #[pg_casbin.extra_columns] comment line after the definition (after a role definition, a #[pg_casbin.constraints] tree line makes its links a tree, and a #[pg_casbin.hints] line gives hints: leafy, most of its nodes are never roles, so that its closure keeps rows of roles only; deep, for a tree, keeping a path per node in place of closure rows; after a request definition, a #[pg_casbin.hints] req(const, var, ..), req(..) line gives the shapes of the queries that check it, with const for a field constant in a statement and var for one that varies per row, so that the rule tables get one index per shape), and view pgcasbin.rule_<model>. Raises an error naming any unsupported feature. max_hierarchy_level: role links followed at most. role_domain_wildcard: role links in this domain apply in every domain. Role pgcasbin_admin owns the rule tables, so its members add indexes, columns and constraints to them as to their own tables; roles pgcasbin_reader (SELECT) and pgcasbin_writer (writes of rule tables) are granted the tables. Needs role pgcasbin_admin.';
