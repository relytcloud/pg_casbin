-- 0.5.1 decides a check by its field's default decision: inlined enforce reads the values decided
-- otherwise from _exceptions().
create function @extschema@._exceptions(
  model text, context text[], field int, request text[], prefix text, max bigint,
  default_decision bool
) returns jsonb
  stable parallel safe strict language c as 'MODULE_PATHNAME', 'exceptions_wrapper';

-- 0.5.1 also indexes the rules whose keyMatch pattern has a `*`, for new models; refresh_model
-- creates the index for an existing one.
