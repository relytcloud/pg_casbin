-- 0.5.1 decides a check by its field's default decision: inlined enforce reads it, and the values
-- decided otherwise, from _default_decision() and _exceptions().
create function @extschema@._exceptions(
  model text, context text[], field int, request text[], prefix text, max bigint
) returns jsonb
  stable parallel safe strict language c as 'MODULE_PATHNAME', 'exceptions_wrapper';
create function @extschema@._default_decision(
  model text, context text[], field int, request text[], prefix text
) returns bool
  stable parallel safe strict language c as 'MODULE_PATHNAME', 'default_decision_wrapper';

-- 0.5.1 also indexes the rules whose keyMatch pattern has a `*`, for new models; refresh_model
-- creates the index for an existing one.

-- 0.5.1 lists candidates as an array only.
drop function @extschema@._candidates(text, text[], int, jsonb, text, bigint);
drop function @extschema@._candidates_support(internal);

-- 0.5.1 removes usage_guide(), deprecated since 0.4.1 for guide().
drop function @extschema@.usage_guide();
