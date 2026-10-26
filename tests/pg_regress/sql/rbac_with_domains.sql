-- Multi-tenant knowledge base: tenants are Casbin domains, datasources are grouped into
-- datasets (g2), and explicit deny rules override allows.
select rbac.create_model($$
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

select * from rbac.load_policy($$
p, admin, t1, ds_all, read, allow
p, team_ml, t1, ds_sales, read, allow
p, bob, t1, src2, read, deny
p, carol, t2, ds_hr, read, allow
g, alice, admin, t1
g, bob, team_ml, t1
g, carol, admin, t2
g2, src1, ds_sales
g2, src2, ds_sales
g2, src3, ds_hr
g2, ds_sales, ds_all
g2, ds_hr, ds_all
$$, 'kb');

create table datasource (id text primary key, emb float8);
insert into datasource values ('src1', 0.1), ('src2', 0.2), ('src3', 0.3), ('src4', 0.4);

-- Roles are scoped to a tenant: carol is admin in t2 only.
select rbac.principals('alice', 't1', 'kb'), rbac.principals('carol', 't1', 'kb');

-- Datasources each user may read in a tenant; src4 belongs to no dataset.
select u.sub, u.dom, coalesce(array_agg(ds.id order by ds.id) filter (where ds.id is not null), '{}') as readable
from (values ('alice', 't1'), ('bob', 't1'), ('carol', 't1'), ('carol', 't2')) u(sub, dom)
left join datasource ds on rbac.enforce(array[u.sub, u.dom, ds.id, 'read'], 'kb')
group by u.sub, u.dom
order by 1, 2;

-- "Top-k most relevant datasources the user may read" (emb stands in for a vector).
select id from datasource ds
where rbac.enforce(array['bob', 't1', ds.id, 'read'], 'kb')
order by abs(ds.emb - 0.25)
limit 2;

-- The same filter in set form. The set also contains granted dataset names.
select * from rbac.enforce_set(array['alice', 't1', null, 'read'], 'kb') order by 1;
select id from datasource ds
where ds.id in (select rbac.enforce_set(array['alice', 't1', null, 'read'], 'kb'))
order by abs(ds.emb - 0.22)
limit 2;

drop table datasource;
select rbac.drop_model('kb');
