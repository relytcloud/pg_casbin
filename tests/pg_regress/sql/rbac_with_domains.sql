-- Multi-tenant knowledge base: tenants are Casbin domains, datasources are grouped into
-- datasets (g2), and explicit deny rules override allows.
select pgcasbin.create_model($$
[request_definition]
r = sub, dom, obj, act
[policy_definition]
p = sub, dom, obj, act, eft
[role_definition]
g = _, _, _
g2 = _, _
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && g2(r.obj, p.obj) && r.act == p.act
$$, 'kb');

select pgcasbin.add_policies(array[
  array['admin', 't1', 'ds_all', 'read', 'allow'],
  array['team_ml', 't1', 'ds_sales', 'read', 'allow'],
  array['bob', 't1', 'src2', 'read', 'deny'],
  array['carol', 't2', 'ds_hr', 'read', 'allow']], model => 'kb');
select pgcasbin.add_roles(array[
  array['alice', 'admin', 't1'],
  array['bob', 'team_ml', 't1'],
  array['carol', 'admin', 't2']], model => 'kb');
select pgcasbin.add_roles(array[
  array['src1', 'ds_sales'],
  array['src2', 'ds_sales'],
  array['src3', 'ds_hr'],
  array['ds_sales', 'ds_all'],
  array['ds_hr', 'ds_all']], 'g2', 'kb');

create table datasource (id text primary key, emb float8);
insert into datasource values ('src1', 0.1), ('src2', 0.2), ('src3', 0.3), ('src4', 0.4);

-- Roles are scoped to a tenant: carol is admin in t2 only.
select pgcasbin.has_link('carol', 'admin', 't2', model => 'kb'), pgcasbin.has_link('carol', 'admin', 't1', model => 'kb');

-- Datasources each user may read in a tenant; src4 belongs to no dataset.
select u.sub, u.dom, coalesce(array_agg(ds.id order by ds.id) filter (where ds.id is not null), '{}') as readable
from (values ('alice', 't1'), ('bob', 't1'), ('carol', 't1'), ('carol', 't2')) u(sub, dom)
left join datasource ds on pgcasbin.enforce(array[u.sub, u.dom, ds.id, 'read'], 'kb')
group by u.sub, u.dom
order by 1, 2;

-- "Top-k most relevant datasources the user may read" (emb stands in for a vector).
select id from datasource ds
where pgcasbin.enforce(array['bob', 't1', ds.id, 'read'], 'kb')
order by abs(ds.emb - 0.25)
limit 2;

-- Rules in t1 that apply to bob through his roles, including the deny.
select p from pgcasbin.get_policy('p', 'kb') p
where p @> '{"dom": "t1"}' and pgcasbin.has_link('bob', p->>'sub', 't1', model => 'kb');

-- Datasources inside a dataset, via the g2 role links.
select ds.id from datasource ds where pgcasbin.has_link(ds.id, 'ds_all', gtype => 'g2', model => 'kb') order by 1;

drop table datasource;
select pgcasbin.drop_model('kb');
