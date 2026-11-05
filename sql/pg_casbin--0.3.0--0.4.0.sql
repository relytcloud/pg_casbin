-- 0.4.0 compiles models on first use in each backend instead of storing them compiled. Column
-- compiled becomes options, of which only create_model's options are read; renaming it and
-- dropping compiler_version leave the table unrewritten.

alter table @extschema@.model rename column compiled to options;
alter table @extschema@.model alter column options set default '{}';
alter table @extschema@.model drop column compiler_version;

-- Checks join role closures on request fields that vary per row, which needs self rows (depth 0)
-- for the rule values they compare; models are refreshed to add them.
alter table @extschema@.role_closure drop constraint role_closure_depth_check;
alter table @extschema@.role_closure add constraint role_closure_depth_check check (depth >= 0);
select @extschema@.refresh_model(name) from @extschema@.model order by name;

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
	"request" TEXT[],
	"valid_for" TEXT,
	"estimate" bigint
) RETURNS SETOF TEXT
STRICT STABLE PARALLEL SAFE SUPPORT @extschema@."_candidates_support"
LANGUAGE c
AS 'MODULE_PATHNAME', 'candidates_wrapper';

-- Internal functions are named with a leading underscore. Renaming keeps the triggers that
-- execute rule_changed.
alter function @extschema@.rule_changed() rename to _rule_changed;
alter function @extschema@.field_names(text, text) rename to _field_names;
comment on function @extschema@._field_names(text, text) is
'Internal, for get_policy and get_role: field names of a rule type in column order; NULL if the model or type does not exist.';
create or replace function @extschema@.get_policy(ptype text default 'p', model text default 'default')
  returns setof jsonb language sql stable
  as $$
    select pg_catalog.jsonb_object(f.names, (array[r.v0, r.v1, r.v2, r.v3, r.v4, r.v5])[1:cardinality(f.names)])
    from @extschema@.rule r, (select @extschema@._field_names(get_policy.ptype, get_policy.model) as names) f
    where r.model = get_policy.model and r.ptype = get_policy.ptype
    order by r.id
  $$;
create or replace function @extschema@.get_role(gtype text default 'g', model text default 'default')
  returns setof jsonb language sql stable
  as $$
    select pg_catalog.jsonb_object(f.names, (array[r.v0, r.v1, r.v2])[1:cardinality(f.names)])
    from @extschema@.rule r, (select @extschema@._field_names(get_role.gtype, get_role.model) as names) f
    where r.model = get_role.model and r.ptype = get_role.gtype
    order by r.id
  $$;

-- Matcher built-ins are stable, so that the planner does not evaluate them on a check's empty rule.
alter function @extschema@.key_match(text, text) stable;
alter function @extschema@.key_match2(text, text) stable;
alter function @extschema@.key_match3(text, text) stable;
alter function @extschema@.key_match4(text, text) stable;
alter function @extschema@.key_match5(text, text) stable;
alter function @extschema@.regex_match(text, text) stable;
alter function @extschema@.glob_match(text, text) stable;
alter function @extschema@.ip_match(text, text) stable;
