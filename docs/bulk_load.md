---
version: 0.5.0
brief: Loading many rules at once with COPY or one INSERT over arrays
---

# Guide: Loading rules in bulk

Rule tables are ordinary tables, so a migration or an import loads them like any other: with `COPY`, or with one `INSERT` whose rows come from array parameters. Both keep the role closures current, as every write does.

## How it works

- **A statement is the unit of work.** The trigger that keeps closures current runs once per statement, over all the rows it changed, and its cost follows those rows. A few large statements are cheaper than many small ones, and far cheaper than a statement per rule.
- **Parameters are per column, not per value.** An `INSERT ... VALUES ($1, $2, $3), ($4, $5, $6), ...` takes a parameter per value and stops at Postgres's limit of 65,535 per statement. An array per column takes as many rows as you like in three parameters.

## COPY

```sql
copy pgcasbin.rule_my_model__g (member, role) from stdin (format csv);
```

Name the columns: `id` is filled from a sequence. Drivers expose `COPY ... FROM STDIN` directly (pgx `CopyFrom`, psycopg `copy`, JDBC `CopyManager`); in psql it is `\copy`.

## INSERT over arrays

```sql
-- $1, $2, $3: text[] of equal length, one element per rule.
insert into pgcasbin.rule_my_model__p (sub, obj, act)
select * from unnest($1::text[], $2::text[], $3::text[])
on conflict do nothing;
```

- Unlike `COPY`, it can skip the rules already there (`on conflict do nothing`), so a load can be run again, and it can return what it wrote (`returning`).
- Extra columns are more arrays: `unnest($1::text[], $2::text[], $3::text[], $4::timestamptz[])`.

## Choosing the statement size

- **Offline, or into a model nobody writes yet:** one statement per rule table, all in one transaction. Loading 90,000 role links of 10,000 domains takes about 2 seconds either way.
- **While others write the same model:** statements of a few thousand rules, each in its own transaction. A statement whose links touch more than 10,000 members and roles locks that role definition's closure against other writes until its transaction ends, where smaller ones lock only the members and roles they touch. Checks are never blocked.
- **Links in the wildcard domain** (`role_domain_wildcard`) apply in every domain, so a statement that changes any rebuilds the whole closure of its role definition. Load them in one statement rather than spread over many.
- The order of the tables does not matter: policies before role links or after.

## After the load

- `analyze` the rule tables, or wait for autovacuum to: checks are planned from their statistics.
- Nothing else: closures were kept current by the load itself, and there is nothing to rebuild. A load that fails or is rolled back leaves no rules and no closure rows.
