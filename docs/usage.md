# Using pg_casbin

pg_casbin evaluates Casbin authorization inside Postgres. A model is registered once, its rules are rows in a table, and `pgcasbin.enforce` checks requests, so any query can be filtered by permission and the planner joins the check with the rest of the query.

This guide is also returned by `select pgcasbin.usage_guide();`. Each function's arguments, defaults and required privileges are in its comment (`\df+ pgcasbin.*`).

## Quickstart

```sql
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
$$, model => 'my_model');

-- Policies: 'reader' may read doc1 and doc2, 'editor' may write doc2.
select pgcasbin.add_policies(array[
  array['reader', 'doc1', 'read'],
  array['reader', 'doc2', 'read'],
  array['editor', 'doc2', 'write']], model => 'my_model');

-- Roles: alice is a reader; bob is an editor and, through that, a reader.
select pgcasbin.add_roles(array[
  array['alice', 'reader'],
  array['bob', 'editor'],
  array['editor', 'reader']], model => 'my_model');

select pgcasbin.enforce(array['alice', 'doc1', 'read'], 'my_model');  -- true

-- The documents bob may read.
create table documents (id text primary key, title text);
insert into documents values ('doc1', 'Intro'), ('doc2', 'Design'), ('doc3', 'Secret');
select d.* from documents d
where pgcasbin.enforce(array['bob', d.id, 'read'], 'my_model');
```

Every `model` argument defaults to `'default'`. Rules and requests are `text[]` in the field order of their definition.

## Models

A model is Casbin `.conf` text registered under a name of up to 32 lowercase letters, digits and single underscores. Managing models requires superuser or a grant.

- `create_model(conf, model, max_hierarchy_level, role_domain_wildcard)`: register a model.
- `drop_model(model)`: drop a model and its rules. To change a model, drop and re-create it.
- `refresh_model(model)`: rebuild a model's indexes and role closures, keeping its rules. This also drops the self rows (`depth` 0) that removed rules leave in the closures.
- Table `pgcasbin.model`: registered models, their `.conf` text and options. Each session compiles a model on first use and keeps up to `pgcasbin.model_cache_size` (default 64) compiled models.

Supported:

- Several definitions per section, numbered as Casbin loads them (`r`, `r2`, ...; `p`, `p2`, ...; up to 256), chosen per `enforce` call. At most 6 fields per policy definition.
- Role definitions `g = _, _` and `g = _, _, _` (with a domain): `g`, `g2`, ...
- Matchers in casbin-rs syntax: `&&`, `||`, `!`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `x in ["a", "b"]`, role calls, and the matching functions below.
- Casbin's five built-in effects, including `priority(p.eft) || deny` and `subjectPriority(p.eft) || deny`. Priorities must be integers.
- `role_domain_wildcard => '*'`: role links in domain `'*'` apply in every domain.

`create_model` rejects anything else with an error naming it. When porting a casbin-go model:

| Not supported                               | Instead                                           |
|---------------------------------------------|---------------------------------------------------|
| `r.act in ("read", "write")`, `=~`          | `r.act in ["read", "write"]`, `regexMatch(a, b)`  |
| ABAC (`r.sub.Owner`), `eval()`              | store attributes as rule fields, or filter in SQL |
| custom functions, conditional role links    | filter in SQL next to `enforce`                   |
| comparing a field with a number (`p.n > 3`) | all values are text; compare text                 |

## Enforcement

`enforce(request, model, context, r, p, e, m)` returns whether the model allows the request.

- Use it in `WHERE` or `JOIN ... ON` with request fields from columns to filter rows by permission (top-k search, pagination, joins).
- With literal model and context arguments, the planner inlines it into joins with the rule tables. A role call such as `g2(r.obj, p.obj)` on a request field read from a column joins the role closure, so the planner can start from the rows or from the rules.
- When only one request field is read from a column and the others are literals, bound parameters or columns of `unnest(array[...])` or `VALUES` over literals (one of a few known values), enforce counts the values that field can be allowed while planning. If there are at most `pgcasbin.candidate_limit` (default 1000; 0 disables this), it adds `field = any(array(<those values>))`, listed when the query runs, so the plan can look the few rows up by key. An integer or other key cast to text is compared in its own type. With `pgcasbin.candidate_form = 'srf'` (default `'array'`) it joins `pgcasbin._candidates(...)` instead, whose row count the planner knows exactly, where it guesses 10 values for an array; pg_search filters by an array inside its index but not by a join.
- When the other fields are known only when the query runs (a generic plan's parameter, a function such as `current_setting`, a column of an enclosing query as in a per-user `LATERAL` top-k), a plain SELECT (no aggregates, grouping, DISTINCT, window functions, locking or WITH) with enforce as a top-level WHERE condition runs as two copies under its ORDER BY: one looking the allowed rows up by key, one checking rows as before. The query counts the candidates once, up to `pgcasbin.candidate_limit`, and runs only one copy; that count is its cost when many rows are allowed. Otherwise it runs per row and raises a NOTICE. Check with `explain`: no `Filter: pgcasbin.enforce(...)` should remain. `set client_min_messages = debug1` logs the SQL a query was rewritten to.
- A NULL request field gives false. No privileges are needed.

```sql
-- Top-k search over what the user may read ($1 = user, $2 = query embedding).
select id from documents d
where pgcasbin.enforce(array[$1, d.id, 'read'], 'my_model')
order by d.embedding <=> $2
limit 10;
```

### Enforce contexts

Like Casbin's `EnforceContext`, a check uses one definition of each section:

- `context => '2'` uses `r2`, `p2`, `e2` and `m2`; the default `''` uses `r`, `p`, `e` and `m`.
- `r`, `p`, `e` and `m` name single definitions: `enforce(req, 'my_model', '2', e => 'e')` uses `r2`, `p2`, `e`, `m2`.
- A matcher reads the fields of the context's `r` and `p` only; a context binding others is an error. Any matcher may call any role definition.
- Effects are always written with `p.eft`; `eft` comes from the context's policy definition.
- A matcher that does not mention the context's policy definition is evaluated once, against an empty rule.

```sql
select pgcasbin.add_policy(array['reader', '/docs/*'], 'p2', 'my_model');
select pgcasbin.enforce(array['alice', '/docs/a'], 'my_model', '2');
```

## Policy management

Policies are the rules of `p`, `p2`, ...; pass `ptype => 'p2'` for other policy definitions. The functions follow Casbin's management API. Writes return false instead of raising when a rule already exists (add) or is missing (remove, update), and a batch then changes nothing. Writes require superuser or a grant; reads require `SELECT` on `pgcasbin.rule`.

- `add_policy`, `add_policies`: add one rule or a batch (`text[][]`).
- `remove_policy`, `remove_policies`, `remove_filtered_policy`: remove rules by value or by field filter.
- `update_policy`: replace a rule.
- `has_policy`: whether a rule exists.
- `get_policy`: rules as `jsonb` keyed by field name; `->>` and `@>` filters use indexes.

```sql
select p from pgcasbin.get_policy('p2', 'my_model') p where p->>'sub' = 'reader';
```

## Role management

Roles are the rules of `g`, `g2`, ...: links `[member, role]` or `[member, role, domain]`; pass `gtype => 'g2'` for other role definitions. Same conventions as policy management.

- `add_role`, `add_roles`: add links.
- `remove_role`, `remove_roles`, `remove_filtered_role`: remove links.
- `update_role`: replace a link.
- `has_role`: whether a direct link exists.
- `has_link`: whether a member reaches a role directly or through other roles. Requires `SELECT` on `pgcasbin.role_closure`.
- `get_role`: links as `jsonb` keyed `member`, `role` (and `dom`).

```sql
-- Policies that apply to bob through any of his roles.
select p from pgcasbin.get_policy(model => 'my_model') p
where pgcasbin.has_link('bob', p->>'sub', model => 'my_model');
```

## Matching functions

The functions a matcher may call are also callable from SQL: `key_match`, `key_match2`..`key_match5`, `regex_match`, `glob_match`, `ip_match` (Casbin's `keyMatch`, ..., `ipMatch`). They follow casbin-rs; an invalid regular expression or network is an error.

## Rule tables and Casbin enforcers

Rules are rows of `pgcasbin.rule` in Casbin's SQL adapter layout (`ptype`, `v0`..`v5`), partitioned per model as `pgcasbin.rule_<model>` and per rule type as `pgcasbin.rule_<model>__<ptype>`.

- `insert`, `update`, `delete` and `copy` on these tables are allowed (bulk loads, Casbin adapters); triggers keep role hierarchies current.
- A check sees exactly the rules visible to its transaction; there is no cache to reload.
- Every change sends `NOTIFY casbin_policy, '<model>'` for applications that also run Casbin enforcers.
- Answers match casbin-go, except: roles are followed at most `max_hierarchy_level` links deep (default 10); an empty `priority` sorts last and other non-integer priorities are an error; matching functions follow casbin-rs on edge cases; `<`, `<=`, `>`, `>=` compare bytes.

## Common mistakes

- Passing the model or context as a bind parameter or variable: correct, but no longer a join.
- Calling `enforce` per row from the application instead of filtering in SQL.
- Porting casbin-go matchers with `in (...)` or `=~` unchanged.
- Expecting `add_policy` or `update_policy` to raise on duplicates; check the returned bool.
- Comparing a request field with a number in a matcher.
