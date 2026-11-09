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

# `make check-ext` runs tests/pg_regress_ext, which need pgvecto.rs and pg_search
# (tests/pg_regress_ext/install.sh), on a temporary instance that preloads them.
REGRESS_EXT = $(sort $(basename $(notdir $(wildcard tests/pg_regress_ext/sql/*.sql))))

check-ext:
	$(pg_regress_installcheck) --temp-instance=tests/pg_regress_ext/tmp_check \
		--temp-config=tests/pg_regress_ext/postgresql.conf --inputdir=tests/pg_regress_ext \
		--outputdir=tests/pg_regress_ext --load-extension=pg_casbin --launcher=$(CURDIR)/tests/pg_regress/launcher $(REGRESS_EXT)

# `make check-repl` runs tests/pg_regress_repl, logical replication between two databases of a
# temporary instance with wal_level = logical.
check-repl:
	$(pg_regress_installcheck) --temp-instance=tests/pg_regress_repl/tmp_check \
		--temp-config=tests/pg_regress_repl/postgresql.conf --inputdir=tests/pg_regress_repl \
		--outputdir=tests/pg_regress_repl --load-extension=pg_casbin --launcher=$(CURDIR)/tests/pg_regress/launcher replication
