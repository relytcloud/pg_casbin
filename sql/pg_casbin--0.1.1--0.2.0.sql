-- 0.2.0 closure updates lock the nodes they touch (rows of pgcasbin.role_node) instead of the
-- whole role definition; refreshing each model adds its role_node partitions.

create table @extschema@.role_node (
  model  text not null,
  gtype  text not null,
  member text not null,
  primary key (model, gtype, member)
) partition by list (model);

select @extschema@.refresh_model(name) from @extschema@.model order by name;
