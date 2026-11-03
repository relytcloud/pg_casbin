-- 0.1.1 compiles role calls into index probes over arrays and keeps role closures incrementally;
-- models stored by 0.1.0 are recompiled and their closures rebuilt.

CREATE FUNCTION @extschema@."refresh_model"(
	"model" TEXT
) RETURNS VOID
STRICT VOLATILE SECURITY DEFINER
LANGUAGE c
AS 'MODULE_PATHNAME', 'refresh_model_wrapper';

revoke execute on function @extschema@.refresh_model(text) from public;

comment on function @extschema@.refresh_model(text) is
'refresh_model(model): recompiles a model from its stored conf with the installed pg_casbin, re-creates its indexes and rebuilds its role closures; rules are kept. Run by extension upgrades. Superuser or granted.';

select @extschema@.refresh_model(name) from @extschema@.model order by name;
