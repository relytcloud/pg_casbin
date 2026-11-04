-- 0.4.0 compiles models on first use in each backend instead of storing them compiled. Column
-- compiled becomes options, of which only create_model's options are read; renaming it and
-- dropping compiler_version leave the table unrewritten.

alter table @extschema@.model rename column compiled to options;
alter table @extschema@.model alter column options set default '{}';
alter table @extschema@.model drop column compiler_version;
