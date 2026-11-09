-- 0.4.1 adds the #[pg_casbin.constraints] tree and #[pg_casbin.hints] leafy and deep directives for
-- role definitions of new models. Existing models keep their tables.

comment on function @extschema@.create_model(text, text, int, text) is
'create_model(conf, model => ''default'', max_hierarchy_level => 10, role_domain_wildcard => NULL): registers a Casbin model (.conf text) under a name of up to 32 lowercase letters, digits and single underscores, and creates its rule tables pgcasbin.rule_<model>__<ptype>, with a column per field and the column definitions of a #[pg_casbin.extra_columns] comment line after the definition (after a role definition, a #[pg_casbin.constraints] tree line makes its links a tree, and a #[pg_casbin.hints] line gives hints: leafy, most of its nodes are never roles, so that its closure keeps rows of roles only; deep, for a tree, keeping a path per node in place of closure rows), and view pgcasbin.rule_<model>. Raises an error naming any unsupported feature. max_hierarchy_level: role links followed at most. role_domain_wildcard: role links in this domain apply in every domain. Superuser or granted.';

comment on function @extschema@.has_link(text, text, text, text, text) is
'has_link(member, role, dom => '''', gtype => ''g'', model => ''default''): Casbin HasLink. True if member reaches role directly or through other roles, in domain dom, up to max_hierarchy_level links. Needs SELECT on pgcasbin._role_closure_<model>__<gtype>, for a deep tree on pgcasbin._role_path_<model>__<gtype> instead, and for a leafy role definition on pgcasbin.rule_<model>__<gtype>.';

-- 0.4.1 creates the tables of models replicated to a logical replication subscriber, and lists a
-- model's tables for publications of it.
create function @extschema@._model_changed() returns trigger
  language c as 'MODULE_PATHNAME', 'model_changed_wrapper';
create function @extschema@.model_tables(model text) returns setof regclass
  stable parallel safe strict language c as 'MODULE_PATHNAME', 'model_tables_wrapper';
create trigger model_changed after insert or delete on @extschema@.model
  for each row execute function @extschema@._model_changed();
alter table @extschema@.model enable replica trigger model_changed;

comment on function @extschema@.model_tables(text) is
'model_tables(model): the tables of a model, its rule tables and the derived tables named with a leading _, to list in a logical replication publication of the model: alter publication p add table <each>. Empty for a model that does not exist.';

-- 0.4.1 lists its guides, and returns them by name; usage_guide() is deprecated for guide().
create function @extschema@.guides() returns table (name text, brief text)
  immutable strict parallel safe language c as 'MODULE_PATHNAME', 'guides_wrapper';
create function @extschema@.guide(name text default 'usage') returns text
  immutable strict parallel safe language c as 'MODULE_PATHNAME', 'guide_wrapper';
comment on function @extschema@.guides() is
'Lists the pg_casbin guides (name, brief) that guide(name) returns.';
comment on function @extschema@.guide(text) is
'guide(name => ''usage''): returns a pg_casbin guide (markdown) for the installed version; guides() lists them. Per-function details are these comments: \df+ pgcasbin.*';
comment on function @extschema@.usage_guide() is
'Deprecated: use guide(), which returns the same guide, and guides() for the others.';
