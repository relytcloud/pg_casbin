# `make installcheck` runs tests/pg_regress and tests/isolation against an installed pg_casbin on a
# running server.
PG_CONFIG ?= pg_config
REGRESS = setup $(sort $(filter-out setup,$(basename $(notdir $(wildcard tests/pg_regress/sql/*.sql)))))
REGRESS_OPTS = --inputdir=tests/pg_regress --outputdir=tests/pg_regress --launcher=$(CURDIR)/tests/pg_regress/launcher
ISOLATION = $(basename $(notdir $(wildcard tests/isolation/specs/*.spec)))
ISOLATION_OPTS = --inputdir=tests/isolation --outputdir=tests/isolation
export PGOPTIONS = -c session_preload_libraries=pg_casbin

PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)
