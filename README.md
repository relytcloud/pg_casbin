# pg_casbin

Casbin-compatible authorization inside Postgres. Each rule type of a Casbin model is a table with
a column per field, written with plain SQL; `pgcasbin.enforce()` checks requests, and a planner hook inlines those checks
so Postgres can join them with the rest of a query (for example a vector search filtered by
permissions).

## Requirements

- Postgres 17 or 18.
- `session_preload_libraries = 'pg_casbin'` (or `shared_preload_libraries`), so the planner hook
  is active for every query. Without it, queries still return correct results, but `enforce()`
  is not rewritten into joins until the library has been loaded.

## Example

```sql
create extension pg_casbin;

select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[role_definition]
g = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
$$, 'docs');

insert into pgcasbin.rule_docs__p (sub, obj, act) values ('reader', 'doc1', 'read');
insert into pgcasbin.rule_docs__g (member, role) values ('alice', 'reader');

select pgcasbin.enforce(array['alice', 'doc1', 'read'], 'docs');              -- true
select id from documents d where pgcasbin.enforce(array['alice', d.id, 'read'], 'docs');
select obj, act from pgcasbin.rule_docs__p where sub = 'reader';
```

More examples are in `tests/pg_regress/sql/`.

## Documentation

[`docs/usage.md`](docs/usage.md), also returned by `select pgcasbin.guide();`, covers models,
rules and checks, what Casbin features are supported ("Models"), and how answers differ from
casbin-go and casbin-rs ("Differences from Casbin").
