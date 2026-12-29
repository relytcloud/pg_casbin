---
version: 0.5.4
brief: Models, rules, checks and their options
---

# Using pg_casbin

pg_casbin evaluates Casbin authorization inside Postgres. A model is registered once, its rules are rows of ordinary tables, and `pgcasbin.enforce` checks requests, so any query can be filtered by permission and the planner joins the check with the rest of the query.

If you have access to a live database, prefer `select pgcasbin.guide();`, which returns this guide for the installed version; `select * from pgcasbin.guides();` lists the others, such as `guide('logical_replication')`. Each function's arguments, defaults and required privileges are in its comment (`\df+ pgcasbin.*`).

## Mental Model

- **A model** is Casbin `.conf` text registered with `create_model`, stored in `pgcasbin.model`.
- **Rules are rows.** Each rule type of a model (`p`, `p2`, ..., `g`, `g2`, ...) is a table, `pgcasbin.rule_<model>__<ptype>`, with a column per field. Users can read and modify it directly with plain SQL.
- Each rule table might have **derived tables**, named with a `_` prefix. Statement triggers on the rule tables keep them up to date, in the same transaction. Users are not supposed to modify them directly.
- **Checks are SQL.** `enforce(request, model)` compiles the model's matcher and effect into a query over the rule tables and closures. With literal model and context arguments, the planner inlines it into the surrounding query as joins, so `where pgcasbin.enforce(array[$user, d.id, 'read'], 'docs')` filters rows like any other join condition.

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
insert into pgcasbin.rule_my_model__p (sub, obj, act) values
  ('reader', 'doc1', 'read'),
  ('reader', 'doc2', 'read'),
  ('editor', 'doc2', 'write');

-- Roles: alice is a reader; bob is an editor and, through that, a reader.
insert into pgcasbin.rule_my_model__g (member, role) values
  ('alice', 'reader'),
  ('bob', 'editor'),
  ('editor', 'reader');

select pgcasbin.enforce(array['alice', 'doc1', 'read'], 'my_model');  -- true

-- The documents bob may read.
create table documents (id text primary key, title text);
insert into documents values ('doc1', 'Intro'), ('doc2', 'Design'), ('doc3', 'Secret');
select d.* from documents d
where pgcasbin.enforce(array['bob', d.id, 'read'], 'my_model');
```

Every `model` argument defaults to `'default'`. Requests are `text[]` in the field order of their definition.

## Models

A model is Casbin `.conf` text registered under a name of up to 32 lowercase letters, digits and single underscores. Managing models requires role `pgcasbin_admin` (see Roles).

- `create_model(conf, model, max_hierarchy_level, role_domain_wildcard)`: register a model and create its tables and views.
- `alter_model(conf, model, max_hierarchy_level, role_domain_wildcard)`: change a model's config and options, keeping its rules. `NULL` keeps what is stored, the config too, and `role_domain_wildcard => ''` removes the wildcard domain. The new config may add, change and drop request definitions, policy effects and matchers, the `#[pg_casbin.hints]` of request definitions, and `#[pg_casbin.constraints] tree` and `#[pg_casbin.hints] leafy` of role definitions; and it may add policy and role definitions (`p2`, `g2`, ...), whose tables it creates. What the rule tables are made for stays: the policy and role definitions there are, their extra columns and hint `deep`; an error names the first that would change, and for such a change the model is dropped and re-created. It re-creates the suggested indexes and rebuilds only the role closures the change affects: none for a change of request hints, all for a change of options. Adding `tree` checks the links there are and fails if they are no tree.
- `drop_model(model)`: drop a model with its tables and views.
- `refresh_model(model)`: re-create a model's views and suggested indexes and rebuild its role closures, keeping its rules. Run it for each model after restoring a dump, which loses the dependencies that let `DROP EXTENSION` drop the models' tables.
- Logical replication: on a subscriber of `pgcasbin.model`, replicated models' tables are created, added and dropped with their rows; publish the schema `pgcasbin`, or `model_tables(model)` for some models, and write only on the primary (`guide('logical_replication')`).
- Table `pgcasbin.model`: registered models, their `.conf` text and options. Each session compiles a model on first use and keeps up to 64 compiled models.

Supported:

- Several definitions per section, numbered as Casbin loads them (`r`, `r2`, ...; `p`, `p2`, ...; up to 256), chosen per `enforce` call. At most 6 fields per policy definition, none named `id` or repeated.
- Role definitions `g = _, _` and `g = _, _, _` (with a domain): `g`, `g2`, ...
- Matchers in casbin-rs syntax: `&&`, `||`, `!`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `x in ["a", "b"]`, role calls, and the matching functions below.
- Casbin's five built-in effects, including `priority(p.eft) || deny` and `subjectPriority(p.eft) || deny`. A field named `priority` is a `bigint` column, and no matcher may read it.
- `role_domain_wildcard => '*'`: role links in domain `'*'` apply in every domain.
- Extra columns of rule tables, declared in a comment line after a policy or role definition (see Rules).

`create_model` rejects anything else with an error naming it. When porting a casbin-go model:

| Not supported                               | Instead                                           |
|---------------------------------------------|---------------------------------------------------|
| `r.act in ("read", "write")`, `=~`          | `r.act in ["read", "write"]`, `regexMatch(a, b)`  |
| ABAC (`r.sub.Owner`), `eval()`              | store attributes as rule fields, or filter in SQL |
| custom functions, conditional role links    | filter in SQL next to `enforce`                   |
| comparing a field with a number (`p.n > 3`) | all values are text; compare text                 |

## Rules

Each rule type of a model is a table, `pgcasbin.rule_<model>__<ptype>`: `pgcasbin.rule_my_model__p`, `pgcasbin.rule_my_model__g2`, ...

- **Columns.** Policy tables have a column per field of their definition (`sub`, `obj`, `act`); role tables have `member`, `role` and, for `g = _, _, _`, `dom`. Fields are `text not null default ''`, so trailing fields may be left out, as Casbin stores them; a field named `priority` is `bigint not null default 9223372036854775807`, so a rule without one comes last. Column `id` keeps insertion order, which breaks priority ties.
- **Identity.** A rule's fields are the table's primary key: a rule is stored once. Inserting it again is a unique violation, or nothing with `on conflict do nothing`.
- **Writes.** `insert`, `update`, `delete`, `copy` and `truncate` all keep the role closures current. Writes need the privilege on the table: role `pgcasbin_writer` has it on every rule table, or grant it per table as for any other table. A failed or rolled-back write leaves nothing behind, closures included.
- **Write cost.** Each write statement plans the statements that keep closures current, which costs more than running them for a change of a few links: about 1 ms per statement. `set pgcasbin.cache_ivm_plans = on` keeps them prepared in the session, which makes such writes about 5 times faster; they are planned again after `analyze` and once a table they read has doubled. A kept plan suits the statement size and the tables it was made for: a session that also loads in bulk, or fills a new model, can run it many times slower than a new plan, so turn the setting on for sessions of small writes to a loaded model. Default off.
- **Deferred maintenance.** With `set pgcasbin.defer_maintenance = on`, write statements only log the rows they change, and the closures are updated once, when the transaction commits: a transaction of many small writes pays for one update, and holds its closure locks only while committing. It behaves like `SET CONSTRAINTS ... DEFERRED`: until the commit, checks in the transaction read the role links as they were (policy rules are read as they are), and what closure updates report, a cycle in a tree or a serialization failure, is raised by `COMMIT`. A transaction that changes more than `pgcasbin.deferred_rows_limit` rows of a rule table (default 100,000) rebuilds that table's closures at commit instead: logged rows are kept in memory until the commit, about 200 bytes each, and a rebuild costs by the size of the model rather than by the rows changed, so raise the limit for large loads into a large model and lower it to save memory; 0 always rebuilds. Turning the setting off in a transaction that has deferred changes takes effect from the next transaction. Default off.
- **Bulk loads.** Load many rules with `COPY`, or one `INSERT` over array parameters: closures are updated once per statement (`guide('bulk_load')`).
- **Notifications.** Every change sends `NOTIFY casbin_policy, '<model>'`, for applications that also run Casbin enforcers.
- **Views.** `pgcasbin.rule_<model>` and `pgcasbin.rule` (with a `model` column) show the rules in Casbin's SQL adapter layout, `id`, `ptype`, `v0`..`v5`, for reading.
- **Extra columns.** Rule tables can hold what the application keeps with a rule (where it came from, who wrote it, which writer it belongs to) in columns that checks never read. Declare them as SQL column definitions in a `#[pg_casbin.extra_columns]` comment line after the definition; Casbin skips the line, so the same config loads in Casbin enforcers. Extra columns are not part of a rule's identity, nor of the views. To add some to an existing model, use `alter table` as a member of `pgcasbin_admin`.
- **Trees.** A `#[pg_casbin.constraints] tree` comment line after a role definition declares its links a tree, such as folders: each member has at most one role per domain, no link is in the wildcard domain, and no link closes a cycle. Writes that break this fail with a unique or check violation. Changes of one link at a time then update the closure as a whole subtree, without walking paths. The constraint is set when the model is created.
- **Leafy roles.** A `#[pg_casbin.hints] leafy` comment line after a role definition says most of its nodes are members only, never roles: users in groups, files in folders. Its closure then keeps the ancestors of roles only, and members reach them through their own links, so adding or removing such a member writes no closure rows, the closure is smaller by about the number of members per role, and moving a folder rewrites the rows of its subfolders only. Checks join one more table. The hint is set when the model is created; it changes no decision.
- **Deep trees.** On a role definition declared a tree, `#[pg_casbin.hints] deep` keeps each node's path to the root, one row per node, in place of a closure row per ancestor: storage shrinks by about the depth, and moving a folder rewrites one row per folder below it. With `leafy` too (`#[pg_casbin.hints] leafy, deep`), only folders with children have a path. Checks look roles up in the paths through a GIN index. Without `#[pg_casbin.constraints] tree`, `deep` is an error.
- **Query shapes.** `create_model` indexes each rule table for checks in which any request field may be the one that varies per row of the query: one index led by each column that checks compare with the request. A `#[pg_casbin.hints] req(const, var, const)` comment line after a request definition names the shapes of the queries that check it instead, one `req(..)` per shape, separated by commas, with `const` for a field that is constant in a statement (a literal or a parameter) and `var` for one that varies per row (a column). Each rule table then gets one index per shape, its constant columns first, which suits the shape better and leaves fewer indexes to write. The hint only chooses indexes: checks of other shapes return the same results, possibly slower. Without it nothing changes. `alter_model` adds, changes or drops it on an existing model.
- **Indexes, constraints and row-level security** on rule tables, extra columns included, are for members of role `pgcasbin_admin` to add, with plain `create index`, `alter table` and `create policy`. Checks read the tables as role `pgcasbin_owner`, a member of their owner, so row-level security limits who writes rules, not what checks see. `refresh_model` re-creates only the indexes and statistics it names `<table>_casbin<n>`. Among them, a model matching objects with `keyMatch` gets a partial index of the rules whose pattern has a `*`, which every check reads; a model created before 0.5.1 gets it from `refresh_model`.
- `has_link(member, role, dom, gtype, model)`: whether a member reaches a role directly or through other roles. Requires `SELECT` on `pgcasbin._role_closure_<model>__<gtype>`; for a deep tree on `pgcasbin._role_path_<model>__<gtype>` instead; and for a leafy role definition on `pgcasbin.rule_<model>__<gtype>` too. Role `pgcasbin_reader` has them.

## Roles

`create extension` creates roles to grant to users, each a member of the one before:

| Role              | May                                                                                   |
| ----------------- | ------------------------------------------------------------------------------------- |
| `pgcasbin_reader` | read every model's rule tables, views and derived tables, and so call `has_link`      |
| `pgcasbin_writer` | also `insert`, `update`, `delete` and `truncate` the rules of every model             |
| `pgcasbin_admin`  | also `create_model`, `alter_model`, `drop_model` and `refresh_model`, and alter the rule tables |

```sql
grant pgcasbin_writer to app;
```

- `enforce` needs none of them: everyone may check requests.
- `pgcasbin_admin` owns every rule table, as if it had created them, so its members run `create index`, `alter table` and `create policy` on them as on their own tables. Its members can attach code to the rule tables that runs as whoever writes rules or checks requests, as the owner of any table can, and can create objects in schema `pgcasbin`: grant it only to roles trusted that far.
- A fourth role, `pgcasbin_owner`, is not for users. pg_casbin works as it, and it owns what only pg_casbin writes: table `pgcasbin.model`, the derived tables and the views. A column of a type or a foreign key in `#[pg_casbin.extra_columns]` needs the privileges on what it refers to granted to `pgcasbin_admin`.
- `create_model`, `alter_model` and `refresh_model` grant a model's tables to the roles, so the grants survive re-creating a model, which grants to other roles do not.
- For a role that writes some models or rule types only, grant on those tables instead: `grant select, insert, delete on pgcasbin.rule_docs__g to docs_app`. Row-level security narrows writes further, to some domains for example.
- Roles belong to the cluster, not the database: every database with pg_casbin shares them, and `drop extension` leaves them.

```
# Extra columns of p, in a model config:
[policy_definition]
p = sub, obj, act
#[pg_casbin.extra_columns] product text not null, created_at timestamptz not null default now()

# Checks of one subject and action over the objects of a table, and of one object and action over users:
[request_definition]
r = sub, obj, act
#[pg_casbin.hints] req(const, var, const), req(var, const, const)

# Folder links as a deep tree, most of whose nodes are files:
[role_definition]
g2 = _, _, _
#[pg_casbin.constraints] tree
#[pg_casbin.hints] leafy, deep
```

```sql
insert into pgcasbin.rule_my_model__p (sub, obj, act) values ('reader', 'doc3', 'read');
delete from pgcasbin.rule_my_model__g where member = 'alice';
-- Policies that apply to bob through any of his roles.
select p.* from pgcasbin.rule_my_model__p p
where pgcasbin.has_link('bob', p.sub, model => 'my_model');
```

## Enforcement

`enforce(request, model, context, r, p, e, m)` returns whether the model allows the request.

- Use it in `WHERE` or `JOIN ... ON` with request fields from columns to filter rows by permission (top-k search, pagination, joins).
- With literal model and context arguments and request fields read from columns of the query, the planner inlines the call as a join: the fields read from columns are the call's key, the query's distinct keys are joined with the rules once, and its rows then join the keys allowed. No rule is looked up per row, whichever fields are read from columns, whatever the effect, and wherever the call is (`WHERE`, `JOIN ... ON`, the select list). A role call such as `g2(r.obj, p.obj)` on a key field joins the role closure. Check with `explain`: no `Filter: pgcasbin.enforce(...)` should remain. `set client_min_messages = debug1` logs the SQL a query was rewritten to.
- Where the matcher equates every key field with a rule field (`r.obj == p.obj`) or links it to one by a role call (`g2(r.obj, p.obj)`), the allowed keys are read from the rules and closures alone, and the query's rows join them like any other table: its own tables are read once, and a top-k may stop at the rows it returns. Under deny-override (`!some(where (p.eft == deny))`) the denied keys are read instead, and the rows are filtered by them, hashed once (`COALESCE(key IS NOT NULL AND NOT (key IN (..)), false)`). Fields that read columns of an enclosing query are then part of the key, so a call in a subquery is not decided again per row of the enclosing one. A key field that is an `integer`, `bigint` or `uuid` column cast to text (`d.id::text`), or such a cast or a text column under a constant prefix or suffix (`'doc:' || d.id::text`), is joined by the column itself, so its index serves: a rule or role link matches where its text is exactly what the cast writes, `'7'` but not `'07'`, as before.
- Otherwise (`keyMatch` and other pattern functions, a comparison other than `==`) the keys decided are those of the rows of the query's `FROM` and `WHERE`, before its `LIMIT`: a top-k decides the keys of every row its other conditions leave, so give it conditions that narrow them. Those rows are read only for a subject that a rule may allow a key it does not name (a pattern such as `doc:*`); for any other, the rules that name their keys are joined with the rows, through an index on the key if there is one, and the rest of the table is not read. The key is compared under its column's collation, as its indexes are, and a condition that another column is `NOT NULL` is left out where its statistics say few rows are NULL, so an index with the key alone can give the keys. Calls joined by `AND` that decide the same key expressions this way are one join with the keys that all of them allow: each decides the keys that the one before it allows, and those rows are read once. In the `WHERE` of a query with `ORDER BY` and `LIMIT`, and no grouping, aggregate, `DISTINCT`, window function or set-returning function, such a call is not a join but a filter that probes the allowed keys, hashed once, so the rows may come in the order of an index and stop at the limit, where a scan may return them in the order asked for: by a column that an ordered index has, by an operator that an index orders by, ascending (`embedding <=> $2`), or by a function of an extension (`pdb.score(id)`). Ranked by any other expression (`1 - (embedding <=> $2)` descending) the rows are sorted anyway, and the call stays a join. The allowed keys are then a `WITH` item of the query, and a test evaluated once skips the scan where there is none. Where every rule matches a key by its value alone (it names the key, reaches it by a role link, or gives a `keyMatch` prefix such as `doc:*`) and the effect is not deny-override, that filter needs no key of the query's rows: the rules give the keys and the prefixes they allow, each a `WITH` item read once (`key IN (..) OR key ^@ ANY (..)`), so what a top-k costs follows the rules of its subject and the rows it scans, not the rows its conditions leave. A rule that denies filters the same way, by the key or prefix it gives, where it decides whatever the others say: under `priority(p.eft) || deny` where it comes before every rule that allows its subject, and always under `some(where (p.eft == allow)) && !some(where (p.eft == deny))`. Only for a subject with another rule that denies are keys of those rows read, each once, to decide the ones a rule also allows: those that these rules name, through an index on the key if there is one, or all of the range where one denies keys it does not name (`doc:*`, or the parent of a row). Tests evaluated once skip the scan where no rule allows or no row passes. Where an index can look rows up by the key's column (the column is its first, or the `WHERE` gives its first a value, as `dataset = $1` does for an index on `(dataset, doc)` or `(dataset, source, doc)`), the query is rewritten as three parts under `UNION ALL`, of which tests evaluated once run what is needed. For a subject whose rules name at most 10,000 keys and match no other, the first 1000 rows in the order of the top-k are filtered, in a `WITH` item `enforce_first_rows`; if fewer than the limit pass, the rows of the keys are fetched by the index (`doc = ANY (..)`) and sorted, exactly. For any other subject, the rows are filtered in the order of the top-k as above. A scan in that order would read most rows to find those of few keys, unless they are among the first. A query with a volatile function is not rewritten this way. Such a filter, and the one by the denied keys, holds the call's tests of its fields for NULL (`COALESCE(.. IS NOT NULL AND key IN (..), false)`), so a scan that an extension makes of the query's own conditions, such as a full-text search, sees it as one condition to evaluate per row.
- A call reading no column is one check for the whole statement: it runs once, with a plan the session keeps.
- A call runs as a function, once per row, when a row may be decided by values another transaction gave it, in `UPDATE`, `DELETE`, `MERGE` and `SELECT ... FOR UPDATE`. One whose keys are decided among the query's rows does too when it reads columns of an enclosing query alone, or when they cannot be read twice with the same result: when the query reads a volatile function, `TABLESAMPLE`, or a subquery with `LIMIT`, `OFFSET` or `DISTINCT ON`, or when a key field is an aggregate, a window function or a subquery. With a model or context argument that is not a literal it also raises a NOTICE.
- In a row-level security policy (`create policy ... using (pgcasbin.enforce(array[current_setting('app.user'), id, 'read'], 'my_model'))`), the call is inlined where the policy applies it, before any other condition sees the table's rows, and the policy's role needs no privilege on the rule tables. The keys decided are those of the whole table.
- A call wrapped in an SQL function, such as `create function i_can_do(obj text, act text) returns bool language sql stable return pgcasbin.enforce(array[current_user::text, obj, act], 'my_model')`, is rewritten like the call written out, in `WHERE` and in a policy alike, if Postgres can inline the function: `language sql`, `stable` or `volatile`, and neither `strict`, `security definer` nor with `set` clauses. Any other wrapper (PL/pgSQL, or a set-returning SQL function selecting the allowed rows) runs the check once per row; use a view for the latter.
- A NULL request field gives false. No privileges are needed.

```sql
-- Top-k search over what the user may read ($1 = user, $2 = query embedding).
select id from documents d
where pgcasbin.enforce(array[$1, d.id, 'read'], 'my_model')
order by d.embedding <=> $2
limit 10;
```

### Batch enforce

To check many requests, send them as one statement: arrays of each request field, unnested into rows. The checks run as joins with the rule tables in one round trip, where a statement per request runs the check's plan and pays for a statement each time.

```sql
-- $1, $2, $3: text[] of equal length, one element per request.
select r.n, pgcasbin.enforce(array[r.sub, r.obj, r.act], 'my_model') as allowed
from unnest($1::text[], $2::text[], $3::text[]) with ordinality as r(sub, obj, act, n)
order by r.n;
```

- Several checks per request go in the same statement: `enforce(..., 'my_model') and enforce(..., 'my_model', '2')`.
- A single check is best sent as a prepared statement, which Postgres stops planning after a few executions.

### Enforce contexts

Like Casbin's `EnforceContext`, a check uses one definition of each section:

- `context => '2'` uses `r2`, `p2`, `e2` and `m2`; the default `''` uses `r`, `p`, `e` and `m`.
- `r`, `p`, `e` and `m` name single definitions: `enforce(req, 'my_model', '2', e => 'e')` uses `r2`, `p2`, `e`, `m2`.
- A matcher reads the fields of the context's `r` and `p` only; a context binding others is an error. Any matcher may call any role definition.
- Effects are always written with `p.eft`; `eft` comes from the context's policy definition.
- A matcher that does not mention the context's policy definition is evaluated once, against an empty rule.

```sql
insert into pgcasbin.rule_my_model__p2 (sub, obj) values ('reader', '/docs/*');
select pgcasbin.enforce(array['alice', '/docs/a'], 'my_model', '2');
```

## Matching functions

The functions a matcher may call are also callable from SQL: `key_match`, `key_match2`..`key_match5`, `regex_match`, `glob_match`, `ip_match` (Casbin's `keyMatch`, ..., `ipMatch`). They follow casbin-rs; an invalid regular expression or network is an error.

## Differences from Casbin

Answers are checked against casbin-go (`tests/casbin-go`) and casbin-rs. Where they differ, or casbin-go leaves the result unspecified:

- **Role depth:** at most `max_hierarchy_level` (default 10) links are followed, as in casbin-go; casbin-rs stops one link earlier on simple chains. The limit is applied when closures are built, so changing it means re-creating the model.
- **`priority(p.eft) || deny`:** the matching rule with the lowest `priority` decides; ties keep insertion order, as casbin-go keeps load order. A priority is a `bigint`: a rule cannot be written with another value, where casbin-go's result depends on load order, and `2` and `02` are one rule, where Casbin keeps both. casbin-rs ignores the priority field.
- **`subjectPriority(p.eft) || deny`:** subjects are ordered by their level in `g`, as in casbin-go, the domain taken from a policy field named `dom`. A subject reachable along several paths takes the deepest level, where casbin-go depends on map order. Levels are capped at 64, and members of cycles no root reaches get level 1. Only contexts whose effect is `subjectPriority` order by subject level; casbin-go does so in every context when `e` is `subjectPriority`, and in none otherwise. casbin-rs lacks this effect.
- **Matching functions** follow casbin-rs on edge cases.
- **`<`, `<=`, `>`, `>=`** compare bytes (`collate "C"`), like Go string comparison.
- **Enforce contexts** follow casbin-go; casbin-rs reads only a field named `eft` of `p`, and evaluates a matcher not mentioning the policy definition once per rule. A context naming a missing or unread definition is an error, where casbin-go reports a recovered panic.
- **Consistency:** a check sees exactly the rules visible to its transaction, its own changes included; there is no in-memory policy to reload or keep in sync with a watcher.

## Common mistakes

- Passing the model or context as a bind parameter or variable: correct, but no longer a join.
- Calling `enforce` per row from the application instead of filtering in SQL.
- Wrapping `enforce` in a PL/pgSQL, `strict` or `security definer` function and filtering rows by it: the check then runs once per row. Use a plain `language sql stable` function.
- Sending a statement per request to check many: send one over arrays (see Batch enforce).
- Writing tables whose names start with `_`: they are derived from the rules and rebuilt from them.
- Writing `array[current_user, d.id, 'read']`: `current_user` is of type `name`, which makes every field a `name`, cut to 63 bytes, and keeps the check from using an index on `d.id`. Write `current_user::text`.
- Porting casbin-go matchers with `in (...)` or `=~` unchanged.
- Writing a `priority` as `text`, from a `text` parameter or a `select ... union all` of quoted literals: Postgres does not cast `text` to `bigint` on assignment. Write the number unquoted, or cast it `::bigint`.
- Comparing a request field with a number in a matcher.
