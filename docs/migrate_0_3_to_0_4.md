---
version: 0.4.0
brief: Upgrading from 0.3 to 0.4: rule tables and application code
---

# Migrating from pg_casbin 0.3 to 0.4

0.4 stores each rule type of a model in its own table, with a column per field, and drops the rule management functions: rules are read and written with plain SQL. Checks (`enforce`, `has_link`) and models (`create_model`, `drop_model`, `refresh_model`) keep their signatures and answers.

## What changes

| 0.3                                                            | 0.4                                                                                 |
|----------------------------------------------------------------|-------------------------------------------------------------------------------------|
| `pgcasbin.rule`, partitioned table (`model, ptype, v0..v5`)    | `pgcasbin.rule`, read-only view in the same layout                                  |
| `pgcasbin.rule_<model>`, partition (`ptype, v0..v5`)           | `pgcasbin.rule_<model>`, read-only view (`id, ptype, v0..v5`)                       |
| `pgcasbin.rule_<model>__<ptype>`, partition (`v0..v5`)         | `pgcasbin.rule_<model>__<ptype>`, table with a column per field, keyed by the fields |
| `add_*`, `remove_*`, `update_*`, `has_policy`, `has_role`      | `insert`, `delete`, `update`, `select` on the rule tables                            |
| `get_policy`, `get_role`                                       | `select` on the rule tables                                                         |
| `pgcasbin.role_closure`, `subject_level`, `role_node`          | `pgcasbin._role_closure_<model>__<gtype>`, `_subject_level_<model>`, `_role_node_<model>__<gtype>` |
| `pgcasbin.rule_id_seq`                                         | `pgcasbin._rule_id_seq`                                                             |
| none                                                           | extra columns of rule tables, `#[pg_casbin.extra_columns]`                          |

Field columns are named after the definition: `p = sub, obj, act` gives `rule_<model>__p (id, sub, obj, act)`. Role tables have `member`, `role` and, for `g = _, _, _`, `dom`. Tables whose names start with `_` are derived from the rules; never write them.

## Before upgrading

- **Field names.** A policy field named `id`, or a field repeated in one definition, cannot become a column. `alter extension` fails on such a model. Re-create it with other field names in 0.3 first.
- **Privileges.** Grants on the dropped `pgcasbin.rule` table and on the removed functions are gone after the upgrade. Plan the grants on the new rule tables (see below).
- **Casbin adapters.** Adapters that wrote `pgcasbin.rule_<model>` must write the rule tables instead. The views can still be read by an adapter's `LoadPolicy`.

## Upgrading

```sql
alter extension pg_casbin update to '0.4.0';
```

The update runs in one transaction. For each model, it detaches the old partitions and turns them into the new rule tables: it drops the `model`, `ptype` and unused `v` columns, renames the others after the fields, and adds the primary key and triggers. No rule row is rewritten. It then rebuilds the role closures and suggested indexes with `refresh_model`. Its time follows building those indexes and closures, as for a `refresh_model` of every model. It holds exclusive locks on the rule tables until it commits.

Check afterwards:

```sql
select model, ptype, count(*) from pgcasbin.rule group by 1, 2 order by 1, 2;
\d pgcasbin.rule_<model>__p
```

## Updating application code

The removed functions map to SQL on the rule tables. With `p = sub, obj, act` in model `docs`:

| 0.3                                                                     | 0.4                                                                                   |
|-------------------------------------------------------------------------|---------------------------------------------------------------------------------------|
| `add_policy(array['alice', 'd1', 'read'], model => 'docs')`             | `insert into pgcasbin.rule_docs__p (sub, obj, act) values ('alice', 'd1', 'read') on conflict do nothing` |
| `add_policies(array[array[...], ...], model => 'docs')`                 | `insert ... values (...), (...)`                                                      |
| `remove_policy(array['alice', 'd1', 'read'], model => 'docs')`          | `delete from pgcasbin.rule_docs__p where (sub, obj, act) = ('alice', 'd1', 'read')`  |
| `remove_filtered_policy(0, array['alice'], model => 'docs')`            | `delete from pgcasbin.rule_docs__p where sub = 'alice'`                               |
| `update_policy(old, new, model => 'docs')`                              | `update pgcasbin.rule_docs__p set act = 'write' where (sub, obj, act) = (...)`       |
| `has_policy(array['alice', 'd1', 'read'], model => 'docs')`             | `select exists (select from pgcasbin.rule_docs__p where (sub, obj, act) = (...))`    |
| `get_policy('p', 'docs')`                                               | `select sub, obj, act from pgcasbin.rule_docs__p order by id`                         |
| `p->>'sub' = 'alice'`, `p @> '{"sub": "alice"}'` on `get_policy`        | `where sub = 'alice'`                                                                 |
| `add_role(array['alice', 'reader'], 'g2', 'docs')`                      | `insert into pgcasbin.rule_docs__g2 (member, role) values ('alice', 'reader')`        |
| `get_role('g', 'docs')`                                                 | `select member, role from pgcasbin.rule_docs__g order by id`                          |

Differences to keep in mind:

- The functions returned false instead of raising. `insert` of an existing rule raises a unique violation, unless it has `on conflict do nothing`; use `returning` or the row count to learn what changed.
- `add_policies` and `remove_policies` changed nothing when any rule of the batch already existed (or was missing). A multi-row `insert ... on conflict do nothing` adds the new rules and skips the others. Check first in the same transaction if the batch must be all or nothing.
- Missing trailing fields still default to `''`; list the columns you set.
- `get_policy` returned `jsonb` keyed by field name; `to_jsonb(r) - 'id'` gives the same from a rule table row, extra columns included.

## Privileges

The functions ran as the extension owner, so callers needed only `EXECUTE`. Writes now need privileges on the rule tables. Grant them like any table's:

```sql
grant select, insert, update, delete on pgcasbin.rule_docs__p, pgcasbin.rule_docs__g to app_writer;
```

Row-level security and constraints on the rule tables now apply to every write. Checks are unaffected: `enforce` reads the tables as the extension owner and needs no privileges.

## New in 0.4: extra columns

Rule tables can carry columns that checks never read, such as metadata or the writer a rule belongs to. Declare them in a comment line after a definition when creating a model:

```
[policy_definition]
p = sub, obj, act
#[pg_casbin.extra_columns] product text not null, statement_id text, created_at timestamptz not null default now()
```

For a migrated model, add them with `alter table pgcasbin.rule_<model>__<ptype> add column ...`. pg_casbin does not change the columns of existing tables.

## Dumps

pg_dump keeps the rule tables, views and rules. After restoring a dump, run `select pgcasbin.refresh_model(name) from pgcasbin.model;`. This restores the dependencies that let `DROP EXTENSION` drop the models' tables.
