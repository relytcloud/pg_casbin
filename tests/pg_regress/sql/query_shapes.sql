-- The shapes of the queries that check a request definition, hinted in a comment line that Casbin
-- skips, choose the indexes of the rule tables: one per shape, its constant columns first.
set max_parallel_workers_per_gather = 0;

create table shape_model (name text primary key, conf text not null);
insert into shape_model values
('acl', $$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
$$),
('rbac', $$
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
$$),
('resource_roles', $$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act
$$),
('domains', $$
[request_definition]
r = sub, dom, obj, act
[policy_definition]
p = sub, dom, obj, act
[role_definition]
g = _, _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && r.obj == p.obj && r.act == p.act
$$),
('tenant', $$
[request_definition]
r = sub, tenant, obj, act
[policy_definition]
p = sub, tenant, obj, act, eft, priority
[role_definition]
g = _, _, _
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = (r.tenant == p.tenant || p.tenant == "*") && (r.act == p.act || p.act == "*") && keyMatch(r.obj, p.obj) && g(r.sub, p.sub, r.tenant)
$$),
('owner', $$
[request_definition]
r = sub, obj, act, owner
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == r.owner || (r.sub == p.sub && r.obj == p.obj && r.act == p.act)
$$);

-- `conf` with `hints` after its request definition r, or as it is without any.
create function hinted(conf text, hints text) returns text language sql as $$
  select coalesce(regexp_replace(conf, '(\nr = [^\n]*\n)', '\1#[pg_casbin.hints] ' || hints || E'\n'), conf)
$$;

-- The indexes create_model suggests on the rules of policy definition p of a model with `hints`.
create function rule_indexes(model text, hints text) returns text language plpgsql as $$
declare
  indexes text;
begin
  perform pgcasbin.create_model(hinted(conf, hints), 'shape_test') from shape_model where name = model;
  select coalesce(string_agg(regexp_replace(indexdef, '.* USING btree ', ''), ' ' order by indexname), 'primary key only')
  into indexes
  from pg_indexes
  where schemaname = 'pgcasbin' and tablename = 'rule_shape_test__p' and indexname ~ '_casbin\d+$';
  perform pgcasbin.drop_model('shape_test');
  return indexes;
end
$$;

-- Without a hint, an index led by each column compared with the request; with one, an index per
-- shape unless the primary key, on the fields in order, serves it. From no field varying to all:
select name as model, hints, rule_indexes(name, hints) as indexes
from shape_model, (values
  (0, null),
  (1, 'req(const, const, const)'),
  (2, 'req(const, const, var)'),
  (3, 'req(const, var, const)'),
  (4, 'req(var, const, const)'),
  (5, 'req(const, var, var)'),
  (6, 'req(var, const, var)'),
  (7, 'req(var, var, const)'),
  (8, 'req(var, var, var)'),
  (9, 'req(const, const, var), req(var, const, const)'),
  (10, 'req(const, var, const), req(var, const, const), req(var, var, const)'),
  (11, 'req(var, const, var), req(var, const, const), req(const, const, const)')
) shape(ordinal, hints)
where name in ('acl', 'rbac', 'resource_roles')
order by name, ordinal;

-- Request definitions of four fields. A column compared with a constant field leads, as does one
-- compared with a literal; the field a pattern matches is in no index but the one of patterns; a
-- field compared with no column changes nothing.
select name as model, hints, rule_indexes(name, hints) as indexes
from shape_model, (values
  (0, null),
  (1, 'req(const, const, const, const)'),
  (2, 'req(const, const, var, const)'),
  (3, 'req(var, const, const, const)'),
  (4, 'req(const, const, const, var)'),
  (5, 'req(var, const, var, const)'),
  (6, 'req(const, var, var, const)'),
  (7, 'req(const, var, var, var)'),
  (8, 'req(var, var, var, const)'),
  (9, 'req(var, var, var, var)'),
  (10, 'req(const, const, var, const), req(var, const, const, const), req(var, const, var, const)')
) shape(ordinal, hints)
where name in ('domains', 'tenant', 'owner')
order by name, ordinal;

-- Each request definition has its own hint, for the rules its matchers read.
select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
#[pg_casbin.hints] req(var, const, const)
r2 = sub, obj
r3 = sub, obj
#[pg_casbin.hints] req(const, var), req(var, var)
[policy_definition]
p = sub, obj, act
p2 = sub, obj
p3 = obj, sub
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
m2 = r2.sub == p2.sub && r2.obj == p2.obj
m3 = r3.sub == p3.sub && r3.obj == p3.obj
$$, 'shape_test');
select tablename, regexp_replace(indexdef, '.* USING btree ', '') as index
from pg_indexes
where schemaname = 'pgcasbin' and tablename like 'rule_shape_test__p%' and indexname ~ '_casbin\d+$'
order by indexname;
select pgcasbin.drop_model('shape_test');

-- A hint only chooses indexes: checks of every shape, hinted or not, decide as without it.
select pgcasbin.create_model(
  hinted(conf, 'req(const, const, var, const), req(var, const, const, const), req(var, const, var, const)'),
  'shapes')
from shape_model where name = 'domains';
select pgcasbin.create_model(conf, 'any_shape') from shape_model where name = 'domains';

insert into pgcasbin.rule_shapes__p (sub, dom, obj, act)
select 'role' || r, 'dom' || t, 'doc' || d, act
from generate_series(1, 20) r, generate_series(1, 2) t, generate_series(1, 200) d,
  unnest(array['read', 'write']) act
where (r + d + t) % 4 = 0;
insert into pgcasbin.rule_shapes__g (member, role, dom)
select 'user' || u, 'role' || (u % 20 + 1), 'dom' || (u % 2 + 1) from generate_series(1, 2000) u;
insert into pgcasbin.rule_any_shape__p (sub, dom, obj, act) select sub, dom, obj, act from pgcasbin.rule_shapes__p;
insert into pgcasbin.rule_any_shape__g (member, role, dom) select member, role, dom from pgcasbin.rule_shapes__g;
analyze;

create table account (name text primary key);
insert into account select 'user' || u from generate_series(1, 4000) u;
create table doc (id text primary key, dom text not null);
insert into doc select 'doc' || d, 'dom' || (d % 2 + 1) from generate_series(1, 300) d;
create table act (name text primary key);
insert into act values ('read'), ('write'), ('delete');
analyze account, doc, act;

select fields_varying,
  count(*) filter (where hinted) as allowed,
  count(*) filter (where hinted is distinct from unhinted) as differing
from (
  select 0, pgcasbin.enforce(array['user3', 'dom2', 'doc2', 'read'], 'shapes'),
    pgcasbin.enforce(array['user3', 'dom2', 'doc2', 'read'], 'any_shape')
  union all
  select 1, pgcasbin.enforce(array['user3', 'dom2', id, 'read'], 'shapes'),
    pgcasbin.enforce(array['user3', 'dom2', id, 'read'], 'any_shape')
  from doc
  union all
  select 1, pgcasbin.enforce(array[name, 'dom1', 'doc7', 'write'], 'shapes'),
    pgcasbin.enforce(array[name, 'dom1', 'doc7', 'write'], 'any_shape')
  from account
  union all
  select 2, pgcasbin.enforce(array[account.name, 'dom1', doc.id, 'read'], 'shapes'),
    pgcasbin.enforce(array[account.name, 'dom1', doc.id, 'read'], 'any_shape')
  from account, doc where account.name < 'user12'
  union all
  select 2, pgcasbin.enforce(array['user4', doc.dom, doc.id, 'write'], 'shapes'),
    pgcasbin.enforce(array['user4', doc.dom, doc.id, 'write'], 'any_shape')
  from doc
  union all
  select 3, pgcasbin.enforce(array['user6', doc.dom, doc.id, act.name], 'shapes'),
    pgcasbin.enforce(array['user6', doc.dom, doc.id, act.name], 'any_shape')
  from doc, act
  union all
  select 4, pgcasbin.enforce(array[account.name, doc.dom, doc.id, act.name], 'shapes'),
    pgcasbin.enforce(array[account.name, doc.dom, doc.id, act.name], 'any_shape')
  from account, doc, act where account.name < 'user12'
) checked(fields_varying, hinted, unhinted)
group by fields_varying order by fields_varying;

-- Whether a line of the plan of `query` is like `pattern`.
create function plan_has(query text, pattern text) returns bool language plpgsql as $$
declare
  plan_line text;
begin
  for plan_line in execute 'explain (costs off) ' || query loop
    if plan_line like pattern then
      return true;
    end if;
  end loop;
  return false;
end
$$;

-- The users who may write a document: the rules of its domain, document and action are an index
-- prefix, which no index of the model without the hint has.
select model,
  plan_has(
    format($$select name from account where pgcasbin.enforce(array[name, 'dom1', 'doc7', 'write'], %L)$$, model),
    '%Index Cond: ((dom = ''dom1''::text) AND (obj = ''doc7''::text) AND (act = ''write''::text))'
  ) as rules_by_constant_columns
from (values ('shapes'), ('any_shape')) v(model);

-- Malformed hints are errors.
select pgcasbin.create_model(hinted(conf, 'req(const, var)'), 'malformed') from shape_model where name = 'acl';
select pgcasbin.create_model(hinted(conf, 'req(const, const, maybe)'), 'malformed') from shape_model where name = 'acl';
select pgcasbin.create_model(hinted(conf, 'req(const, const, var) req(var, const, const)'), 'malformed') from shape_model where name = 'acl';
select pgcasbin.create_model(hinted(conf, 'leafy'), 'malformed') from shape_model where name = 'acl';
select pgcasbin.create_model(replace(conf, E'p = sub, obj, act\n', E'p = sub, obj, act\n#[pg_casbin.hints] req(const, const, var)\n'), 'malformed')
from shape_model where name = 'acl';

drop function plan_has, rule_indexes, hinted;
drop table account, doc, act, shape_model;
select pgcasbin.drop_model('shapes');
select pgcasbin.drop_model('any_shape');
