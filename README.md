<h1 align="center">pg_casbin</h1>

[Casbin](https://casbin.org)-compatible authorization inside Postgres. It fuses enforce with a
query's other filters for a better plan.

## Requirements

- Postgres 17 or 18.
- `session_preload_libraries = 'pg_casbin'` (or `shared_preload_libraries`).

## Install

pg_casbin is a [pgrx](https://github.com/pgcentralfoundation/pgrx) extension.

```sh
cargo install --locked cargo-pgrx --version 0.18.1
cargo pgrx init --pg17 "$(which pg_config)"   # or --pg18
cargo pgrx install --release
```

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

-- Check one request.
select pgcasbin.enforce(array['alice', 'doc1', 'read'], 'docs');  -- true
-- Filter your own table by permission.
select id from documents d where pgcasbin.enforce(array['alice', d.id, 'read'], 'docs');
-- Rules are plain tables.
select obj, act from pgcasbin.rule_docs__p where sub = 'reader';
```

## Top-k search over permitted rows

Without pg_casbin, the application has to pick one:

- **Post-filter**. Search first, then drop what the user may not read, fetching again until there
  are k results. Slow for a user who may read little.
- **Pre-filter**. List what the user may read first, then search within it. Slow for a user who
  may read a lot.

With pg_casbin, search and enforce are one query, and Postgres picks the cheaper order for each
user. This works with vector and full-text indexes such as
[pgvector](https://github.com/pgvector/pgvector) and
[pg_search](https://github.com/paradedb/paradedb).

```sql
-- $1 = user, $2 = query embedding
select id from documents d
where pgcasbin.enforce(array[$1, d.id, 'read'], 'docs')
order by d.embedding <=> $2
limit 10;
```

## License

[Apache-2.0](LICENSE)
