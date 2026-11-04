# Using pg_casbin

pg_casbin evaluates Casbin authorization inside Postgres. A Casbin model is registered once; its rules are rows in a table; `pgcasbin.enforce` checks a request and can filter any query by permission, joined with the rest of the query by the planner.

This guide is also returned by `select pgcasbin.usage_guide();`. Each function's details (arguments, defaults, return values, required privileges) are in its comment:

```sql
\df+ pgcasbin.*
select p.oid::regprocedure, obj_description(p.oid, 'pg_proc')
from pg_proc p where p.pronamespace = 'pgcasbin'::regnamespace order by 1;
```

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

-- Policies: role 'reader' may read doc1 and doc2, 'editor' may write doc2.
select pgcasbin.add_policies(array[
  array['reader', 'doc1', 'read'],
  array['reader', 'doc2', 'read'],
  array['editor', 'doc2', 'write']], model => 'my_model');

-- Roles: alice is a reader, bob is an editor and, through that, a reader.
select pgcasbin.add_roles(array[
  array['alice', 'reader'],
  array['bob', 'editor'],
  array['editor', 'reader']], model => 'my_model');

-- One request.
select pgcasbin.enforce(array['alice', 'doc1', 'read'], model => 'my_model');  -- true

-- Filter a table: the documents bob may read.
create table documents (id text primary key, title text);
insert into documents values ('doc1', 'Intro'), ('doc2', 'Design'), ('doc3', 'Secret');
select d.* from documents d
where pgcasbin.enforce(array['bob', d.id, 'read'], model => 'my_model');  -- doc1, doc2
```

Every `model` argument defaults to `'default'`. Rules and requests are `text[]` in the order of the model's `policy_definition` / `request_definition`.

## Models

A model is Casbin `.conf` text registered under a name (up to 32 lowercase letters, digits and single underscores). Requires superuser or a grant.

- `create_model(conf, model, max_hierarchy_level, role_domain_wildcard)`: register a model.
- `drop_model(model)`: drop a model and all of its rules. To change a model, drop and re-create it.
- `refresh_model(model)`: recompile a model with the installed pg_casbin and rebuild what is derived from it (indexes, role closures), keeping its rules. Upgrades run it on every model.
- Table `pgcasbin.model`: registered models and their `.conf` text.

Supported model features:

- Several requests, policies, effects and matchers (`r`, `r2`, ..., `m`, `m2`, ...), chosen per `enforce` call (see Enforce contexts); at most 6 fields per policy.
- Role definitions `g = _, _`, and `g = _, _, _` with a domain; several of them (`g`, `g2`, ...).
- Matchers in casbin-rs syntax: `&&`, `||`, `!`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `x in ["a", "b"]`, role calls, and the matching functions below.
- Casbin's five built-in effects, including `priority(p.eft) || deny` and `subjectPriority(p.eft) || deny`.
- Roles shared by all domains: `role_domain_wildcard => '*'` makes role links in domain `'*'` apply in every domain.

`create_model` rejects anything else with an error naming it. When porting a casbin-go model:

| Not supported                                | Instead                                            |
|----------------------------------------------|----------------------------------------------------|
| `r.act in ("read", "write")`, `=~`           | `r.act in ["read", "write"]`, `regexMatch(a, b)`   |
| ABAC (`r.sub.Owner`), `eval()`               | store attributes as rule fields, or filter in SQL  |
| custom functions, conditional role links     | filter in SQL next to `enforce`                    |
| comparing a field with a number (`p.n > 3`)  | all values are text; compare text                  |

## Enforcement

`enforce(request, model)` returns whether the model allows the request.

- Use it in `WHERE` or `JOIN ... ON` with request fields taken from columns, to filter rows by permission in the same query (top-k vector search, pagination, joins with other tables).
- With a literal model name (and literal context arguments), the planner inlines it into joins with the rule tables. A model name passed as a bind parameter or variable still gives correct results, but runs per row and raises a NOTICE saying so. Check with `explain`: no `Filter: pgcasbin.enforce(...)` should remain.
- A NULL request field gives false.
- No privileges are needed.

```sql
-- Top-k search over what the user may read ($1 = user, $2 = query embedding).
select id from documents d
where pgcasbin.enforce(array[$1, d.id, 'read'], model => 'my_model')
order by d.embedding <=> $2
limit 10;
```

## Enforce contexts

A model may define several of each section, numbered as in Casbin: `r`, `r2`, `r3`, ... (no `r1`). Like Casbin's `EnforceContext`, `enforce(request, model, context, r, p, e, m)` checks a request with one definition of each:

- `context => '2'` uses `r2`, `p2`, `e2` and `m2`, as `NewEnforceContext("2")` does. The default `''` uses `r`, `p`, `e`, `m`.
- `r`, `p`, `e`, `m` name one definition instead: `enforce(req, 'my_model', '2', e => 'e')` uses `r2`, `p2`, `e`, `m2`.
- A matcher reads only the fields of the context's `r` and `p`; using it in another context is an error, as in Casbin. Role definitions (`g`, `g2`, ...) can be called from any matcher.
- Effects are written with `p.eft` whatever the policy definition, and take `eft` from the context's policy definition.
- A matcher that does not mention the context's policy definition is evaluated once, against an empty rule, as in Casbin.
- Rules of `p2`, `p3`, ... are added with `ptype => 'p2'`.

```sql
select pgcasbin.add_policy(array['reader', '/docs/*'], 'p2', 'my_model');
select pgcasbin.enforce(array['alice', '/docs/a'], 'my_model', '2');
```

## Policy management

Policies are the `p` rules: who may do what. The functions follow Casbin's management API. Writes return false instead of raising when a rule already exists (add) or is missing (remove, update), and a batch then changes nothing. Writes require superuser or a grant; reads require `SELECT` on `pgcasbin.rule`.

- `add_policy`, `add_policies`: add one rule or a batch (`text[][]`).
- `remove_policy`, `remove_policies`, `remove_filtered_policy`: remove rules, by value or by field filter.
- `update_policy`: replace a rule.
- `has_policy`: whether a rule exists.
- `get_policy`: rules as `jsonb` keyed by field name; filters with `->>` and `@>` use indexes.

```sql
select p from pgcasbin.get_policy(model => 'my_model') p where p->>'sub' = 'reader';
```

## Role management

Roles are the `g` rules (and `g2`, ...): links `[member, role]`, or `[member, role, domain]`. Pass `gtype => 'g2'` for other role definitions. Same conventions as policy management.

- `add_role`, `add_roles`: add links.
- `remove_role`, `remove_roles`, `remove_filtered_role`: remove links.
- `update_role`: replace a link.
- `has_role`: whether a direct link exists.
- `has_link`: whether a member reaches a role directly or through other roles. Requires `SELECT` on `pgcasbin.role_closure`.
- `get_role`: links as `jsonb` keyed `member`, `role` (and `dom`).

```sql
-- Rules that apply to bob through any of his roles.
select p from pgcasbin.get_policy(model => 'my_model') p
where pgcasbin.has_link('bob', p->>'sub', model => 'my_model');
```

## Matching functions

The functions a matcher may call, also callable from SQL: `key_match`, `key_match2`..`key_match5`, `regex_match`, `glob_match`, `ip_match` (Casbin's `keyMatch`, ..., `ipMatch`). They follow casbin-rs; an invalid regular expression or network is an error.

## Rule tables and Casbin enforcers

Rules are rows in `pgcasbin.rule`, partitioned per model as `pgcasbin.rule_<model>` with Casbin SQL adapter columns `ptype`, `v0`..`v5`.

- Direct `insert`, `update`, `delete` and `copy` on `pgcasbin.rule_<model>` are allowed (for bulk loads or a Casbin adapter); triggers keep role hierarchies current.
- Rule changes are transactional: a check sees exactly the rules visible to its transaction. There is no cache to reload.
- Every change sends `NOTIFY casbin_policy, '<model>'`, for applications that also run Casbin enforcers and need to reload them.
- Answers match casbin-go except: roles are followed at most `max_hierarchy_level` links deep (default 10); `priority` must be an integer (empty sorts last, other text is an error; casbin-go's order is then undefined); matching functions follow casbin-rs on edge cases; `<`, `<=`, `>`, `>=` compare bytes.

## Common mistakes

- Passing the model name as a bind parameter or variable: correct, but no longer a join.
- Fetching rows and calling `enforce` per row from the application instead of filtering in SQL.
- Porting casbin-go matchers that use `in (...)` or `=~` unchanged.
- Expecting `add_policy` or `update_policy` to raise on duplicates; check the returned bool.
- Comparing a request field with a number in a matcher.
