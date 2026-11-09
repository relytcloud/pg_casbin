# A deep tree keeps a path per node. Concurrent changes lock the nodes whose paths they rewrite:
# a move and a new node below the moved one run one after the other, and the paths end up as a
# rebuild would compute them.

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
#[pg_casbin.constraints] tree
#[pg_casbin.hints] deep
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj
$$, 'iso');
  -- root <- d <- f, root <- e
  insert into pgcasbin.rule_iso__g (member, role) values ('d', 'root'), ('f', 'd'), ('e', 'root');
  -- Whether every node in a link has its path to the root, and no other node has one but '', a
  -- value of p.sub.
  create function paths_ok() returns bool language sql as $$
    with recursive walk(member, path) as (
      select n, array[n] from (
        select role n from pgcasbin.rule_iso__g union select member from pgcasbin.rule_iso__g
      ) nodes where n not in (select member from pgcasbin.rule_iso__g)
      union all
      select l.member, l.member || w.path from walk w join pgcasbin.rule_iso__g l on l.role = w.member
    )
    select coalesce(array_agg(row(member, path)::text order by member), array[]::text[]) =
      (select coalesce(array_agg(row(member, path)::text order by member), array[]::text[])
       from pgcasbin._role_path_iso__g where member <> '')
    from walk
  $$;
}

teardown
{
  drop function paths_ok();
  drop extension pg_casbin;
}

session s1
step s1_begin { begin; }
step s1_move { update pgcasbin.rule_iso__g set role = 'e' where (member, role) = ('d', 'root'); }
step s1_commit { commit; }

session s2
step s2_begin { begin; }
step s2_below_moved { insert into pgcasbin.rule_iso__g (member, role) values ('f2', 'f'); }
step s2_at_target { insert into pgcasbin.rule_iso__g (member, role) values ('e2', 'e'); }
step s2_commit { commit; }

session s3
step s3_check { select paths_ok(), pgcasbin.has_link('f2', 'e', model => 'iso') as f2_below_e; }

# A node added below the moved one waits for the move, then takes the new path.
permutation s1_begin s1_move s2_begin s2_below_moved s1_commit s2_commit s3_check

# A node added at the move's target does not wait.
permutation s1_begin s1_move s2_begin s2_at_target s2_commit s1_commit s3_check
