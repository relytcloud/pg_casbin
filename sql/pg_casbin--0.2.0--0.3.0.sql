-- 0.3.0 keys rules by their fields: the primary key of pgcasbin.rule becomes (model, ptype,
-- v0..v5), which every model's rule partitions inherit, and the (model, ptype, id) index is gone.
-- id stays, numbering rules in insertion order.

alter table @extschema@.rule drop constraint rule_pkey;
alter table @extschema@.rule drop constraint rule_model_ptype_v0_v1_v2_v3_v4_v5_key;
alter table @extschema@.rule add primary key (model, ptype, v0, v1, v2, v3, v4, v5);
