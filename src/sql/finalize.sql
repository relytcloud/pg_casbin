-- Objects that depend on the tables and on pg_casbin's functions.

-- On a logical replication subscriber, creates, adds and drops the tables of replicated models.
create trigger model_changed after insert or update or delete on @extschema@.model
  for each row execute function @extschema@._model_changed();
alter table @extschema@.model enable replica trigger model_changed;

grant usage on schema @extschema@ to public;
grant select on @extschema@.model to public;
-- Inserting into a rule table needs only INSERT on it.
grant usage on sequence @extschema@._rule_id_seq to public;
revoke execute on function
  @extschema@.create_model(text, text, int, text), @extschema@.drop_model(text),
  @extschema@.refresh_model(text), @extschema@.alter_model(text, text, int, text)
  from public;

-- Roles to grant to users, each a member of the one before: pgcasbin_reader reads every model's
-- rules and derived tables, pgcasbin_writer writes the rule tables, and pgcasbin_admin manages
-- models and owns their rule tables, as their creator would. pgcasbin_owner is not for users:
-- pg_casbin works as it, and it owns what only pg_casbin writes, the catalog and the derived
-- tables. Roles are shared by the databases of a cluster, so they may exist already and DROP
-- EXTENSION leaves them.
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
  if pg_catalog.to_regrole('pgcasbin_owner') is null then
    create role pgcasbin_owner nologin in role pgcasbin_admin;
  end if;
end
$$;
alter table @extschema@.model owner to pgcasbin_owner;
-- Creating an index needs CREATE on the schema of its table.
grant create on schema @extschema@ to pgcasbin_admin;
grant execute on function
  @extschema@.create_model(text, text, int, text), @extschema@.drop_model(text),
  @extschema@.refresh_model(text), @extschema@.alter_model(text, text, int, text)
  to pgcasbin_admin;

-- Reference for each object, shown by \df+ / \dt+ and obj_description(); docs/usage.md is the overview.
comment on function @extschema@.guides() is
'Lists the pg_casbin guides (name, brief) that guide(name) returns.';
comment on function @extschema@.guide(text) is
'guide(name => ''usage''): returns a pg_casbin guide (markdown) for the installed version; guides() lists them. Per-function details are these comments: \df+ pgcasbin.*';

comment on function @extschema@.create_model(text, text, int, text) is
'create_model(conf, model => ''default'', max_hierarchy_level => 10, role_domain_wildcard => NULL): registers a Casbin model (.conf text) under a name of up to 32 lowercase letters, digits and single underscores, and creates its rule tables pgcasbin.rule_<model>__<ptype>, with a column per field and the column definitions of a #[pg_casbin.extra_columns] comment line after the definition (after a role definition, a #[pg_casbin.constraints] tree line makes its links a tree, and a #[pg_casbin.hints] line gives hints: leafy, most of its nodes are never roles, so that its closure keeps rows of roles only; deep, for a tree, keeping a path per node in place of closure rows; after a request definition, a #[pg_casbin.hints] req(const, var, ..), req(..) line gives the shapes of the queries that check it, with const for a field constant in a statement and var for one that varies per row, so that the rule tables get one index per shape), and view pgcasbin.rule_<model>. Raises an error naming any unsupported feature. max_hierarchy_level: role links followed at most. role_domain_wildcard: role links in this domain apply in every domain. Role pgcasbin_admin owns the rule tables, so its members add indexes, columns and constraints to them as to their own tables; roles pgcasbin_reader (SELECT) and pgcasbin_writer (writes of rule tables) are granted the tables. Needs role pgcasbin_admin.';
comment on function @extschema@.drop_model(text) is
'drop_model(model): drops a model with its rule tables and view. Needs role pgcasbin_admin.';
comment on function @extschema@.alter_model(text, text, int, text) is
'alter_model(conf, model => ''default'', max_hierarchy_level => NULL, role_domain_wildcard => NULL): changes a model''s config and options, keeping its rules; NULL keeps what is stored, and role_domain_wildcard '''' removes the wildcard domain. Request definitions, policy effects and matchers may be added, changed and dropped, as may the #[pg_casbin.hints] of request definitions, and constraint tree and hint leafy of role definitions; policy and role definitions may be added (p2, g2, ...), which creates their tables. The policy and role definitions there are, their extra columns and hint deep must stay as they are: an error names the first that would change. Re-creates the suggested indexes, and rebuilds the role closures the change affects. Adding constraint tree fails if the links break it. Needs role pgcasbin_admin.';
comment on function @extschema@.refresh_model(text) is
'refresh_model(model): recompiles a model from its stored conf with the installed pg_casbin, re-creates its views and suggested indexes (named <table>_casbin<n>) and rebuilds its role closures; rules are kept. Grants the tables to roles pgcasbin_reader and pgcasbin_writer again. Run by extension upgrades. Needs role pgcasbin_admin.';

comment on function @extschema@.model_tables(text) is
'model_tables(model): the tables of a model, its rule tables and the derived tables named with a leading _, to list in a logical replication publication of the model: alter publication p add table <each>. Empty for a model that does not exist.';

comment on function @extschema@.enforce(text[], text, text, text, text, text, text) is
'enforce(request text[], model => ''default'', context => '''', r, p, e, m => '''') returns bool: true if the model allows the request, given in request_definition order: enforce(array[''alice'', d.id, ''read''], ''docs''). Like Casbin''s enforce contexts, the request is checked with definitions r<context>, p<context>, e<context> and m<context>; r, p, e or m name one of them instead: enforce(req, ''docs'', ''2'', e => ''e''). False if any argument is NULL; an error if the field count differs from the request definition, a definition does not exist, or the matcher reads fields of definitions outside the context. With literal model and context arguments, the planner inlines it into joins with the rule tables; otherwise it runs per row and a NOTICE says so.';

comment on function @extschema@.has_link(text, text, text, text, text) is
'has_link(member, role, dom => '''', gtype => ''g'', model => ''default''): Casbin HasLink. True if member reaches role directly or through other roles, in domain dom, up to max_hierarchy_level links. Needs SELECT on pgcasbin._role_closure_<model>__<gtype>, for a deep tree on pgcasbin._role_path_<model>__<gtype> instead, and for a leafy role definition on pgcasbin.rule_<model>__<gtype>; role pgcasbin_reader has them.';
comment on function @extschema@.key_match(text, text) is 'Casbin keyMatch(key, pattern): * matches any suffix, e.g. /foo/* matches /foo/bar.';
comment on function @extschema@.key_match2(text, text) is 'Casbin keyMatch2(key, pattern): * and :name segments, e.g. /res/:id.';
comment on function @extschema@.key_match3(text, text) is 'Casbin keyMatch3(key, pattern): * and {name} segments, e.g. /res/{id}.';
comment on function @extschema@.key_match4(text, text) is 'Casbin keyMatch4(key, pattern): like keyMatch3; repeated {name} must match equal values.';
comment on function @extschema@.key_match5(text, text) is 'Casbin keyMatch5(key, pattern): like keyMatch3, ignoring a query string in key.';
comment on function @extschema@.regex_match(text, text) is 'Casbin regexMatch(key, pattern): pattern is a regular expression; an invalid one is an error.';
comment on function @extschema@.glob_match(text, text) is 'Casbin globMatch(key, pattern): shell glob pattern.';
comment on function @extschema@.ip_match(text, text) is 'Casbin ipMatch(ip, network): ip is in the CIDR network (or equals the address).';

comment on table @extschema@.model is 'Registered Casbin models: name and .conf text. Managed by create_model/alter_model/drop_model.';
