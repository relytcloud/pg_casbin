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

-- Inlined checks may list the values of a per-row request field through candidates(), whose row
-- count its support function gives the planner.
CREATE FUNCTION @extschema@."candidates_support"(
	"request" internal
) RETURNS internal
IMMUTABLE PARALLEL SAFE
LANGUAGE c
AS 'MODULE_PATHNAME', 'candidates_support_wrapper';

CREATE FUNCTION @extschema@."candidates"(
	"model" TEXT,
	"context" TEXT[],
	"field" INT,
	"request" TEXT[],
	"valid_for" TEXT,
	"estimate" bigint
) RETURNS SETOF TEXT
STRICT STABLE PARALLEL SAFE SUPPORT @extschema@."candidates_support"
LANGUAGE c
AS 'MODULE_PATHNAME', 'candidates_wrapper';
