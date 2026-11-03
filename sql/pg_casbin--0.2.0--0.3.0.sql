-- 0.3.0 keys rules by their fields: the primary key of pgcasbin.rule becomes (model, ptype,
-- v0..v5), which every model's rule partitions inherit, and the (model, ptype, id) index is gone.
-- id stays, numbering rules in insertion order. Closure updates of role definitions with a domain
-- stay within the changed domains and lock nodes per domain; subject levels are partitioned by
-- model. Both tables hold only derived rows, so they are re-created and every model refreshed.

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

select @extschema@.refresh_model(name) from @extschema@.model order by name;
