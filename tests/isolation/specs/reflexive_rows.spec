# Removing the last rule holding a value drops its reflexive closure row; a concurrent rule with the
# same value keeps the row or adds it again, so the rows end up as a rebuild would compute them.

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
$$, 'refl');
  insert into pgcasbin.rule_refl__p (sub, obj, act) values ('bob', 'doc', 'read');
  -- Whether the reflexive rows are those of the rules' subjects (and '').
  create function reflexive_ok() returns bool language sql as $$
    select array(select member from pgcasbin.role_closure where model = 'refl' and depth = 0 order by 1)
      = array(select '' union select sub from pgcasbin.rule_refl__p order by 1)
  $$;
}

teardown
{
  drop function reflexive_ok();
  drop extension pg_casbin;
}

session s1
step s1_begin { begin; }
step s1_rr { begin isolation level repeatable read; }
step s1_remove { delete from pgcasbin.rule_refl__p where (sub, obj, act) = ('bob', 'doc', 'read'); }
step s1_commit { commit; }

session s2
step s2_begin { begin; }
step s2_add { insert into pgcasbin.rule_refl__p (sub, obj, act) values ('bob', 'doc', 'write'); }
step s2_commit { commit; }

session s3
# The subject read from a row joins the closure, reflexive rows included.
step s3_check { select reflexive_ok(), pgcasbin.enforce(array[u.name, 'doc', 'write'], 'refl') as bob_writes from (select 'bob' as name) u; }

# The remove locks bob's row first: the add waits, then adds the row again.
permutation s1_begin s1_remove s2_begin s2_add s1_commit s2_commit s3_check

# The add locks the row first: the remove waits, then sees bob's new rule and keeps the row.
permutation s2_begin s2_add s1_begin s1_remove s2_commit s1_commit s3_check

# Under REPEATABLE READ the remove could not see the rule it would wait for: it keeps the row.
permutation s2_begin s2_add s1_rr s1_remove s2_commit s1_commit s3_check
