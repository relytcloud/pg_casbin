---
version: 0.5.3
brief: Replicating models and rules from a primary to logical replication subscribers
---

# Guide: Replicating pg_casbin with logical replication

This guide setups one RW instance, which owns the models and rules, and other instances subscribe to the `pgcasbin` schema and run `enforce` against local copies.

## How it works

- **Each instance installs pg_casbin** at the same version, with `session_preload_libraries` as on the primary. `enforce` and the planner hook run locally; logical replication copies rows, not tables.
- **Models replicate with their rows of `pgcasbin.model`.** On a subscriber, a trigger on `pgcasbin.model`, enabled for replicas only, creates a replicated model's tables and drops them with it. Subscribers never call `create_model` or `drop_model`.
- **Rules and derived tables replicate with their rows.** Statement triggers on the primary's rule tables update the derived tables (`_role_closure_*`, ...) in the same transaction, which subscribers apply as one. Subscribers never run those triggers themselves, so their derived tables are the primary's, never stale against their rules.
- **Subscribers are read-only for pg_casbin.** Writing rules or running `refresh_model` there makes the copies diverge from the primary, or breaks replication on conflicting keys.

## Setup

On the primary, two publications: the models alone, and the whole schema.

```sql
create publication pgcasbin_model for table pgcasbin.model;
create publication pgcasbin for tables in schema pgcasbin;
```

On each subscriber, subscribe to the models first: `create subscription` fails on published tables that do not exist yet, and the models' rows create them.

```sql
create subscription pgcasbin connection 'host=primary dbname=app user=replicator' publication pgcasbin_model;
-- once pgcasbin.model is copied (srsubstate = 'r' in pg_subscription_rel):
alter subscription pgcasbin add publication pgcasbin;
```

## Replicating some models

To replicate some models only, publish their rows of `pgcasbin.model` with a row filter (PG 15+), and their tables, listed by `pgcasbin.model_tables(model)`, in place of the schema:

```sql
-- primary
create publication pgcasbin_model for table pgcasbin.model where (name in ('docs'));
create publication pgcasbin_rules;
select format('alter publication pgcasbin_rules add table %s', string_agg(t::text, ', '))
from pgcasbin.model_tables('docs') t \gexec

-- each subscriber, as in Setup
create subscription pgcasbin connection '...' publication pgcasbin_model;
alter subscription pgcasbin add publication pgcasbin_rules;
```

A listed table leaves the publication when it is dropped, so a model dropped and re-created on the primary needs its tables added again. To replicate other models, change the row filter (`alter publication pgcasbin_model set table pgcasbin.model where (...)`), add their tables, and refresh the subscriptions.

## Adding a model

1. Primary: `create_model(...)`, then write rules as usual.
2. Each subscriber, once the model's row has arrived: `alter subscription pgcasbin refresh publication;`, which copies the model's tables, each from its own snapshot, then follows their changes.

Step 2 is a Postgres limitation: a subscription's tables are those its publications had when it was created or last refreshed, also for `for tables in schema`, so rows of tables created since are skipped. pg_casbin cannot refresh it for you, as `alter subscription ... refresh publication` cannot run in a transaction block, such as the apply worker's.

Until the refresh, the model's tables on that subscriber are empty, and until all of them are ready (`srsubstate = 'r'` in `pg_subscription_rel`), its checks may disagree with the primary. To add models without a step per model, refresh on a schedule, with pg_cron say:

```sql
select cron.schedule('pgcasbin_refresh', '* * * * *', 'alter subscription pgcasbin refresh publication');
```

A refresh that finds no new tables copies nothing.

## Changing rules

Write rules on the primary only, with any SQL, `copy` and `truncate` included. Subscribers apply the changed rows of the rule tables and of the derived tables. Large closure changes ship many rows; the `leafy` and `deep` hints make them smaller.

## Dropping or changing a model

`drop_model(...)` on the primary drops the model on subscribers too, and their sessions compile it again if it is re-created.

`alter_model(...)` on the primary changes the model on subscribers too: they create the tables of the rule types it adds, change the constraints of a tree, and re-create the suggested indexes; rebuilt closures arrive as rows. Those tables are new to the subscription, as the tables of a new model are: add them to a publication that lists tables, then refresh each subscriber. For a change `alter_model` does not make, drop the model, then add it again.

## Caveats

- `NOTIFY casbin_policy` is sent on the primary only. Casbin enforcers listen there.
- Sequence `pgcasbin._rule_id_seq` is not replicated. After promoting a subscriber, `setval` it past `max(id)` of the rule tables.
- A replicated model that does not compile on a subscriber, as with another pg_casbin version, stops its replication until the versions match.
- Indexes of your own on a subscriber's rule tables are fine.
