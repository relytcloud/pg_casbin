# A leafy role definition keeps closure rows of roles only: a node gets them with its first member
# and loses them with its last. Concurrent changes to the members of a node, and to the node's own
# links, run one after the other, and the closure ends up as a rebuild would compute it.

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
#[pg_casbin.hints] leafy
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj
$$, 'iso');
  -- root <- d <- x, root <- e; d is a role with one member, x is a leaf.
  insert into pgcasbin.rule_iso__g (member, role) values ('d', 'root'), ('x', 'd'), ('e', 'root');
  -- Whether the maintained closure has the rows of every role, and of roles only.
  create function closure_ok() returns bool language sql as $$
    with recursive paths(member, role, depth) as (
      select member, role, 1 from pgcasbin.rule_iso__g where member <> role
      union
      select p.member, l.role, p.depth + 1 from paths p join pgcasbin.rule_iso__g l on l.member = p.role
      where p.depth < 10
    )
    select coalesce(array_agg(row(member, role, depth)::text order by member, role), array[]::text[]) =
      (select coalesce(array_agg(row(member, role, depth)::text order by member, role), array[]::text[])
       from pgcasbin._role_closure_iso__g where depth > 0)
    from (
      select member, role, min(depth) depth from paths
      where member <> role and member in (select role from pgcasbin.rule_iso__g)
      group by 1, 2
    ) c
  $$;
}

teardown
{
  drop function closure_ok();
  drop extension pg_casbin;
}

session s1
step s1_begin { begin; }
step s1_drop_member { delete from pgcasbin.rule_iso__g where (member, role) = ('x', 'd'); }
step s1_member_of_e { insert into pgcasbin.rule_iso__g (member, role) values ('y', 'e'); }
step s1_commit { commit; }

session s2
step s2_begin { begin; }
step s2_member_of_d { insert into pgcasbin.rule_iso__g (member, role) values ('z', 'd'); }
step s2_move_e { update pgcasbin.rule_iso__g set role = 'd' where (member, role) = ('e', 'root'); }
step s2_commit { commit; }

session s3
step s3_check { select closure_ok(), pgcasbin.has_link('z', 'root', model => 'iso') as z_reaches_root, pgcasbin.has_link('y', 'd', model => 'iso') as y_reaches_d; }

# d loses its last member while another member joins it: the join waits, then gives d its rows.
permutation s1_begin s1_drop_member s2_begin s2_member_of_d s1_commit s2_commit s3_check

# e gets its first member while e moves under d: the move waits, then rewrites e's new rows.
permutation s1_begin s1_member_of_e s2_begin s2_move_e s1_commit s2_commit s3_check
