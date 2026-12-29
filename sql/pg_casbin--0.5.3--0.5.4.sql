-- 0.5.4 stores the priority of a rule as a bigint, where it was text: '' becomes the last
-- priority, 9223372036854775807, which is the column's default. The upgrade fails on a priority
-- that is no integer, and on rules that differ only in how their priority is written ('2', '02').
create function @extschema@.retype_priority_0_5_3_to_0_5_4(model text) returns void
  language c as 'MODULE_PATHNAME', 'retype_priority_0_5_3_to_0_5_4_wrapper';
select @extschema@.retype_priority_0_5_3_to_0_5_4(name) from @extschema@.model order by name;
drop function @extschema@.retype_priority_0_5_3_to_0_5_4(text);
