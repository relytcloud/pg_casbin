# pg_casbin

Casbin-compatible authorization inside Postgres. Enforce with other filters.

## Requirements

- Postgres 17 or 18.
- `session_preload_libraries = 'pg_casbin'` (or `shared_preload_libraries`).

## Install

pg_casbin is a standard [pgrx](https://github.com/pgcentralfoundation/pgrx) extension. `rustup` picks
up the pinned nightly from `rust-toolchain.toml`.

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

select pgcasbin.enforce(array['alice', 'doc1', 'read'], 'docs');              -- true
select id from documents d where pgcasbin.enforce(array['alice', d.id, 'read'], 'docs');
select obj, act from pgcasbin.rule_docs__p where sub = 'reader';
```

More examples are in `tests/pg_regress/sql/`.
