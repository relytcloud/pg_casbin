# Concurrent role-link changes lock only the nodes they touch: changes to disjoint parts of a
# tree do not wait for each other, overlapping ones run one after the other, and the closure ends
# up as a rebuild would compute it.

setup
{
  create extension pg_casbin;
  select pgcasbin.create_model($$
[request_definition]
r = sub, obj
[policy_definition]
p = sub, obj
[role_definition]
g = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj
$$, 'iso');
  -- root <- d <- f, root <- e
  insert into pgcasbin.rule_iso__g (member, role) values ('d', 'root'), ('f', 'd'), ('e', 'root');
  -- Whether the maintained closure equals the closure computed from the links.
  create function closure_ok() returns bool language sql as $$
    with recursive paths(member, role, depth) as (
      select member, role, 1 from pgcasbin.rule_iso__g where member <> role
      union
      select p.member, l.role, p.depth + 1 from paths p join pgcasbin.rule_iso__g l on l.member = p.role
      where p.depth < 10
    )
    select coalesce(array_agg(row(member, role, depth)::text order by member, role), array[]::text[]) =
      (select coalesce(array_agg(row(member, role, depth)::text order by member, role), array[]::text[])
       from pgcasbin.role_closure where model = 'iso' and depth > 0)
    from (select member, role, min(depth) depth from paths where member <> role group by 1, 2) c
  $$;
}

teardown
{
  drop function closure_ok();
  drop extension pg_casbin;
}

session s1
step s1_begin { begin; }
step s1_file { insert into pgcasbin.rule_iso__g (member, role) values ('f1', 'd'); }
step s1_move { update pgcasbin.rule_iso__g set role = 'e' where (member, role) = ('d', 'root'); }
step s1_link { insert into pgcasbin.rule_iso__g (member, role) values ('a', 'b'); }
step s1_commit { commit; }

session s2
step s2_begin { begin; }
step s2_rr { begin isolation level repeatable read; }
step s2_file { insert into pgcasbin.rule_iso__g (member, role) values ('f2', 'd'); }
step s2_file_in_moved { insert into pgcasbin.rule_iso__g (member, role) values ('f3', 'f'); }
step s2_file_at_target { insert into pgcasbin.rule_iso__g (member, role) values ('f4', 'e'); }
step s2_link { insert into pgcasbin.rule_iso__g (member, role) values ('b', 'root'); }
step s2_policy { insert into pgcasbin.rule_iso__p (sub, obj) values ('root', 'doc'); }
step s2_commit { commit; }

session s3
step s3_check { select closure_ok(), pgcasbin.has_link('a', 'root', model => 'iso') as a_reaches_root; }

# Two new files in one folder: neither waits.
permutation s1_begin s1_file s2_begin s2_file s1_commit s2_commit s3_check

# A policy write does not wait for an uncommitted link change.
permutation s1_begin s1_file s2_begin s2_policy s2_commit s1_commit s3_check

# Moving d under e and adding a file under e (what the move reuses): neither waits.
permutation s1_begin s1_move s2_begin s2_file_at_target s1_commit s2_commit s3_check

# Adding a file inside the moved subtree waits for the move, then sees it.
permutation s1_begin s1_move s2_begin s2_file_in_moved s1_commit s2_commit s3_check

# a -> b and b -> root: the second waits, then also links a to root.
permutation s1_begin s1_link s2_begin s2_link s1_commit s2_commit s3_check

# Under REPEATABLE READ the second cannot see what it would wait for: serialization failure,
# at once on nodes already locked by the move...
permutation s1_begin s1_move s2_rr s2_file_in_moved s1_commit s2_commit s3_check
# ...and after waiting on a node the other transaction is adding.
permutation s1_begin s1_link s2_rr s2_link s1_commit s2_commit s3_check
