-- Catalog and rule storage, created before pg_casbin's functions.

create table @extschema@.model (
  name       text primary key check (name ~ '^[a-z][a-z0-9]*(_[a-z0-9]+)*$' and length(name) <= 32),
  conf       text not null,                -- verbatim Casbin model text, compiled on first use
  options    jsonb not null default '{}',  -- create_model's options; unset ones take defaults
  updated_at timestamptz not null default now()
);
select pg_catalog.pg_extension_config_dump('@extschema@.model', '');

-- Insertion order of rules (priority ties, view order): the id column of every rule table.
-- create_model() adds, per model:
--   @extschema@.rule_<model>__<ptype>          the rules of one p/g type, a column per field
--                                              (member, role and dom for role definitions)
--   @extschema@.rule_<model>                   view of them in Casbin's SQL adapter layout
--   @extschema@.rule                           view of every model's, with a model column
-- and tables derived from the rules, maintained by triggers on the rule tables (names starting
-- with _ are not for users to write; dom columns only for role definitions with a domain):
--   @extschema@._role_closure_<model>__<gtype> (member, role, dom, depth): transitive closure of
--     a role definition, by shortest path up to max_hierarchy_level. Self rows (member = role,
--     depth 0, dom '') are kept only for the values of rule fields that matchers compare with
--     request fields in role calls, which checks join; they hold in every domain. Hinted leafy,
--     it holds the rows of roles only, and their self rows; hinted deep, it stays empty.
--   @extschema@._role_path_<model>__<gtype>    (member, dom, path): for a tree hinted deep, each
--     node with its roles up to the root, nearest first, in place of closure rows.
--   @extschema@._role_node_<model>__<gtype>    (dom, member): locked by closure updates so that
--     only updates touching the same nodes of the same domain wait for each other: FOR UPDATE on
--     those whose closure rows they rewrite, FOR KEY SHARE on those whose closure rows they reuse.
--     Rows are added when first locked.
--   @extschema@._subject_level_<model>         (dom, name, level): level of each subject in role
--     definition g (roots are 0), for models with subjectPriority(p.eft) || deny: rules of deeper
--     subjects take precedence, as in casbin-go.
create sequence @extschema@._rule_id_seq;
select pg_catalog.pg_extension_config_dump('@extschema@._rule_id_seq', '');
