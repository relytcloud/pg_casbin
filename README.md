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

## Known limitations

`create_model` rejects models that use anything below with an error naming it, except where noted.

- **At most 256 definitions per section** (`p` .. `p256`); Casbin has no limit.
- **At most 6 fields per policy definition**, the `v0`..`v5` columns of Casbin's SQL adapters
  that the read-only views `pgcasbin.rule_<model>` and `pgcasbin.rule` show rules in. A policy
  field cannot be named `id`, the column of insertion order.
- **Role definitions are `g = _, _` or `g = _, _, _`.** Conditional role links
  (`g = _, _, (_, _)`) and role-name matching functions (`AddNamedMatchingFunc`) are not
  supported.
- **Domain matching** is limited to one literal wildcard domain per model
  (`create_model(..., role_domain_wildcard => '*')`): role links in that domain apply in every
  domain, as with casbin-go's `AddNamedDomainMatchingFunc("g", "keyMatch", util.KeyMatch)` and
  `*` links. Other domain matching functions are not supported.
- **Matcher syntax is casbin-rs's (rhai), not casbin-go's (govaluate).** Supported: `&&`, `||`,
  `!`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `x in ["a", "b"]`, role calls (`g`, `g2`, ...),
  `keyMatch`, `keyMatch2`..`keyMatch5`, `regexMatch`, `globMatch` and `ipMatch`. Not supported:
  `eval()`, attribute access (ABAC, `r.sub.Owner`), application-defined functions, and
  govaluate-only syntax such as `r.obj in ("a", "b")` or `=~`.
- **Request and rule values are text.** `pgcasbin.enforce` takes a `text[]`; comparing a field with
  a number literal is rejected.
- **Effects** are Casbin's five built-ins; custom effectors are not supported.
- **Priorities must be integers** to match casbin-go. casbin-go's priority sort treats a
  non-integer `priority` (including empty) as less than every rule and every rule as less than
  it, so where such a rule lands depends on load order and on `LoadPolicy` vs `AddPolicy`.
  pg_casbin sorts an empty `priority` last, and a non-integer one makes `pgcasbin.enforce` fail
  with an error.
- **Rules are unique.** A rule type's fields are the primary key of its table, so inserting a
  rule that already exists is a unique violation (or nothing, with `on conflict do nothing`).

## Differences from casbin-go

Answers are checked against casbin-go (`tests/casbin-go`) and casbin-rs. Where they differ, or
where casbin-go leaves the result unspecified, pg_casbin behaves as follows.

- **Role depth:** at most `max_hierarchy_level` (default 10) role links are followed, as in
  casbin-go. casbin-rs stops one link earlier on simple chains. The limit is applied when the
  role closure is built, so changing it requires dropping and re-creating the model.
- **`priority(p.eft) || deny`:** the matching rule with the lowest integer `priority` decides,
  as casbin-go orders rules; ties keep insertion order, as casbin-go keeps load order. Empty and
  non-integer priorities are a known limitation (above). casbin-rs 2.20 ignores the priority field
  and uses load order.
- **`subjectPriority(p.eft) || deny`:** subjects are ordered by their level in role definition
  `g`, as in casbin-go (the domain comes from a policy field named `dom`). When a subject is
  reachable along several paths, the deepest level wins; casbin-go's result depends on map
  iteration order. Levels are capped at 64, and members of cycles that no root reaches get
  level 1. casbin-rs does not support this effect.
- **`subjectPriority` with several effects:** pg_casbin orders by subject level in every context
  whose effect is `subjectPriority`, and only there. casbin-go sorts rules by subject level only
  when `e` itself is `subjectPriority`, and then for every policy definition: an `e2 =
  subjectPriority(...)` decides by priority and load order, and with `e = subjectPriority(...)`,
  contexts using a `priority` effect also break priority ties by subject level.
- **Built-in functions** (`keyMatch2`..`keyMatch5`, `regexMatch`, `globMatch`, `ipMatch`) are
  evaluated by casbin-rs's implementations; edge cases follow casbin-rs rather than casbin-go.
  Invalid patterns (a bad regular expression or network) raise an SQL error.
- **`<`, `<=`, `>`, `>=` on text** compare bytes (`collate "C"`), like Go string comparison.
- **Enforce contexts** (`r2`, `p2`, `e2`, `m2`, ...) follow casbin-go: a context names one
  definition per section, the matcher reads only the context's `r` and `p`, and the effect takes
  `eft` from the context's policy definition. casbin-rs only reads a field named `eft` of `p`,
  so it treats every matching `p2` rule as allow. A context naming a missing definition, or one
  whose `r` and `p` the matcher does not read, is an error; casbin-go reports a recovered panic.
- **A matcher that does not mention the context's policy definition** (no `p.`, or `p2.` for
  `p2`) is evaluated once against an empty rule, as in casbin-go, so the rules' `eft` values do
  not count. casbin-rs evaluates it once per rule.
- **NULL request fields:** `pgcasbin.enforce` returns false when any request field is NULL.
- **Consistency:** rules are ordinary rows, so a check sees exactly the rules visible to its
  transaction, including that transaction's own changes. There is no in-memory policy that must
  be reloaded or kept in sync with a watcher. Rule changes send `NOTIFY casbin_policy, '<model>'`
  for applications that also run Casbin enforcers.
