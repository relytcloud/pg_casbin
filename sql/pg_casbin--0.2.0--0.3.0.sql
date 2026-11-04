-- 0.3.0 keys rules by their fields: the primary key of pgcasbin.rule becomes (model, ptype,
-- v0..v5), which every model's rule partitions inherit, and the (model, ptype, id) index is gone.
-- id stays, numbering rules in insertion order. Closure updates of role definitions with a domain
-- stay within the changed domains and lock nodes per domain; subject levels are partitioned by
-- model. Both tables hold only derived rows, so they are re-created and every model refreshed.
-- Models may define several requests, policies, effects and matchers; enforce() takes the enforce
-- context choosing among them.

alter table @extschema@.rule drop constraint rule_pkey;
alter table @extschema@.rule drop constraint rule_model_ptype_v0_v1_v2_v3_v4_v5_key;
alter table @extschema@.rule add primary key (model, ptype, v0, v1, v2, v3, v4, v5);

drop table @extschema@.role_node;
create table @extschema@.role_node (
  model  text not null,
  gtype  text not null,
  dom    text not null,
  member text not null,
  primary key (model, gtype, dom, member)
) partition by list (model);

drop table @extschema@.subject_level;
create table @extschema@.subject_level (
  model text not null,
  dom   text not null,
  name  text not null,
  level int  not null,
  primary key (model, dom, name)
) partition by list (model);

drop function @extschema@.enforce(text[], text);
CREATE FUNCTION @extschema@."enforce"(
	"request" TEXT[],
	"model" TEXT DEFAULT 'default',
	"context" TEXT DEFAULT '',
	"r" TEXT DEFAULT '',
	"p" TEXT DEFAULT '',
	"e" TEXT DEFAULT '',
	"m" TEXT DEFAULT ''
) RETURNS bool
STABLE PARALLEL SAFE COST 1000
LANGUAGE c
AS 'MODULE_PATHNAME', 'enforce_wrapper';
comment on function @extschema@.enforce(text[], text, text, text, text, text, text) is
'enforce(request text[], model => ''default'', context => '''', r, p, e, m => '''') returns bool: true if the model allows the request, given in request_definition order: enforce(array[''alice'', d.id, ''read''], ''docs''). Like Casbin''s enforce contexts, the request is checked with definitions r<context>, p<context>, e<context> and m<context>; r, p, e or m name one of them instead: enforce(req, ''docs'', ''2'', e => ''e''). False if any argument is NULL; an error if the field count differs from the request definition, a definition does not exist, or the matcher reads fields of definitions outside the context. With literal model and context arguments, the planner inlines it into joins with the rule tables; otherwise it runs per row and a NOTICE says so.';

select @extschema@.refresh_model(name) from @extschema@.model order by name;
