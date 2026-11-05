-- 0.4.0 compiles models on first use in each backend instead of storing them compiled. Column
-- compiled becomes options, of which only create_model's options are read; renaming it and
-- dropping compiler_version leave the table unrewritten.

alter table @extschema@.model rename column compiled to options;
alter table @extschema@.model alter column options set default '{}';
alter table @extschema@.model drop column compiler_version;

-- Inlined checks may list the values of a per-row request field through _candidates(), whose row
-- count its support function gives the planner.
CREATE FUNCTION @extschema@."_candidates_support"(
	"request" internal
) RETURNS internal
IMMUTABLE PARALLEL SAFE
LANGUAGE c
AS 'MODULE_PATHNAME', 'candidates_support_wrapper';

CREATE FUNCTION @extschema@."_candidates"(
	"model" TEXT,
	"context" TEXT[],
	"field" INT,
	"request" jsonb,
	"valid_for" TEXT,
	"estimate" bigint
) RETURNS SETOF TEXT
STRICT STABLE PARALLEL SAFE SUPPORT @extschema@."_candidates_support"
LANGUAGE c
AS 'MODULE_PATHNAME', 'candidates_wrapper';

-- Internal functions are named with a leading underscore.
alter function @extschema@.rule_changed() rename to _rule_changed;

-- Matcher built-ins are stable, so that the planner does not evaluate them on a check's empty rule.
alter function @extschema@.key_match(text, text) stable;
alter function @extschema@.key_match2(text, text) stable;
alter function @extschema@.key_match3(text, text) stable;
alter function @extschema@.key_match4(text, text) stable;
alter function @extschema@.key_match5(text, text) stable;
alter function @extschema@.regex_match(text, text) stable;
alter function @extschema@.glob_match(text, text) stable;
alter function @extschema@.ip_match(text, text) stable;

-- Each rule type is stored in its own table with a column per field, read and written with SQL,
-- in place of the partitions of pgcasbin.rule and the rule management functions. Tables derived
-- from the rules become standalone per role definition, named with a leading _.
drop function
  @extschema@.add_policy(text[], text, text), @extschema@.add_policies(text[], text, text),
  @extschema@.remove_policy(text[], text, text), @extschema@.remove_policies(text[], text, text),
  @extschema@.remove_filtered_policy(int, text[], text, text), @extschema@.update_policy(text[], text[], text, text),
  @extschema@.has_policy(text[], text, text), @extschema@.get_policy(text, text),
  @extschema@.add_role(text[], text, text), @extschema@.add_roles(text[], text, text),
  @extschema@.remove_role(text[], text, text), @extschema@.remove_roles(text[], text, text),
  @extschema@.remove_filtered_role(int, text[], text, text), @extschema@.update_role(text[], text[], text, text),
  @extschema@.has_role(text[], text, text), @extschema@.get_role(text, text),
  @extschema@.field_names(text, text);

-- The rule tables keep the sequence of pgcasbin.rule.id, which is dropped below.
alter sequence @extschema@.rule_id_seq owned by none;
alter sequence @extschema@.rule_id_seq rename to _rule_id_seq;
grant usage on sequence @extschema@._rule_id_seq to public;

-- Each model's partitions of pgcasbin.rule become its rule tables, without rewriting them.
create function @extschema@.migrate_rule_tables_0_3_to_0_4(model text) returns void
  language c as 'MODULE_PATHNAME', 'migrate_rule_tables_0_3_to_0_4_wrapper';
select @extschema@.migrate_rule_tables_0_3_to_0_4(name) from @extschema@.model order by name;
drop function @extschema@.migrate_rule_tables_0_3_to_0_4(text);
drop table @extschema@.rule;

-- The derived tables are rebuilt from the rules by refresh_model, which also creates the views,
-- indexes and the dependencies that let DROP EXTENSION drop a model's tables.
drop table @extschema@.role_closure, @extschema@.role_node, @extschema@.subject_level;
select @extschema@.refresh_model(name) from @extschema@.model order by name;

comment on function @extschema@.create_model(text, text, int, text) is
'create_model(conf, model => ''default'', max_hierarchy_level => 10, role_domain_wildcard => NULL): registers a Casbin model (.conf text) under a name of up to 32 lowercase letters, digits and single underscores, and creates its rule tables pgcasbin.rule_<model>__<ptype>, with a column per field and the column definitions of a #[pg_casbin.extra_columns] comment line after the definition, and view pgcasbin.rule_<model>. Raises an error naming any unsupported feature. max_hierarchy_level: role links followed at most. role_domain_wildcard: role links in this domain apply in every domain. Superuser or granted.';
comment on function @extschema@.drop_model(text) is
'drop_model(model): drops a model with its rule tables and view. Re-create a model to change it. Superuser or granted.';
comment on function @extschema@.refresh_model(text) is
'refresh_model(model): recompiles a model from its stored conf with the installed pg_casbin, re-creates its views and suggested indexes (named <table>_casbin<n>) and rebuilds its role closures; rules are kept. Run by extension upgrades. Superuser or granted.';
comment on function @extschema@.has_link(text, text, text, text, text) is
'has_link(member, role, dom => '''', gtype => ''g'', model => ''default''): Casbin HasLink. True if member reaches role directly or through other roles, in domain dom, up to max_hierarchy_level links. Needs SELECT on pgcasbin._role_closure_<model>__<gtype>.';
