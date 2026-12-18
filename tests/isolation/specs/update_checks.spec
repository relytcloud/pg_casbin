# A check of an UPDATE decides a row by the key it has once its lock is granted, the values a
# concurrent transaction committed. It is not inlined: a join would check the row again with the
# rules it first joined only.

setup
{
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
$$, 'upd');
  insert into pgcasbin.rule_upd__p (sub, obj, act)
    values ('alice', 'draft', 'write'), ('alice', 'shared', 'write');
  create table notes (id int primary key, folder text, body text);
  insert into notes values (1, 'draft', ''), (2, 'draft', ''), (3, 'draft', '');
}

teardown
{
  drop table notes;
  drop extension pg_casbin;
}

session s1
step s1_begin { begin; }
step s1_move { update notes set folder = case id when 1 then 'locked' else 'shared' end where id in (1, 2); }
step s1_commit { commit; }

session s2
step s2_write { update notes set body = 'by alice' where pgcasbin.enforce(array['alice', folder, 'write'], 'upd') returning id; }

# Note 1 moves out of what alice may write, note 2 into another folder she may.
permutation s1_begin s1_move s2_write s1_commit
