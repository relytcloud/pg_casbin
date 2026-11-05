# With domains, closure updates lock nodes per domain: drives that share node names do not wait for
# each other, the same drive does, and changes to wildcard-domain links lock the whole closure.

setup
{
  create extension pg_casbin;
  select pgcasbin.create_model($$
[request_definition]
r = sub, dom, obj
[policy_definition]
p = sub, dom, obj
[role_definition]
g = _, _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && r.obj == p.obj
$$, 'isod', role_domain_wildcard => '*');
  -- In drives A and B: root <- d <- f, root <- e; in every drive: root <- x.
  select pgcasbin.add_roles(array[
    array['d', 'root', 'A'], array['f', 'd', 'A'], array['e', 'root', 'A'],
    array['d', 'root', 'B'], array['f', 'd', 'B'], array['e', 'root', 'B'],
    array['x', 'root', '*']], model => 'isod');
  -- Whether the maintained closure equals the closure computed from the links: a path takes the
  -- domain of its first concrete link and may use wildcard links anywhere.
  create function closure_ok() returns bool language sql as $$
    with recursive paths(member, role, dom, depth) as (
      select v0, v1, v2, 1 from pgcasbin.rule_isod__g where v0 <> v1
      union
      select p.member, l.v1, case when p.dom = '*' then l.v2 else p.dom end, p.depth + 1
      from paths p join pgcasbin.rule_isod__g l
        on l.v0 = p.role and (l.v2 = p.dom or l.v2 = '*' or p.dom = '*')
      where p.depth < 10
    )
    select coalesce(array_agg(row(dom, member, role, depth)::text order by dom, member, role), array[]::text[]) =
      (select coalesce(array_agg(row(dom, member, role, depth)::text order by dom, member, role), array[]::text[])
       from pgcasbin.role_closure where model = 'isod' and depth > 0)
    from (select dom, member, role, min(depth) depth from paths where member <> role group by 1, 2, 3) c
  $$;
}

teardown
{
  drop function closure_ok();
  drop extension pg_casbin;
}

session s1
step s1_begin { begin; }
step s1_move_a { select pgcasbin.update_role(array['d', 'root', 'A'], array['d', 'e', 'A'], model => 'isod'); }
step s1_commit { commit; }

session s2
step s2_begin { begin; }
step s2_rr { begin isolation level repeatable read; }
step s2_file_b { select pgcasbin.add_role(array['g', 'f', 'B'], model => 'isod'); }
step s2_file_a { select pgcasbin.add_role(array['g', 'f', 'A'], model => 'isod'); }
step s2_wildcard { select pgcasbin.add_role(array['y', 'root', '*'], model => 'isod'); }
step s2_commit { commit; }

session s3
step s3_check { select closure_ok(), pgcasbin.has_link('g', 'root', 'A', model => 'isod') as g_in_a, pgcasbin.has_link('g', 'e', 'A', model => 'isod') as g_under_e_in_a; }

# The same nodes in another drive: no wait.
permutation s1_begin s1_move_a s2_begin s2_file_b s1_commit s2_commit s3_check

# Inside the moved subtree of the same drive: waits for the move, then sees it.
permutation s1_begin s1_move_a s2_begin s2_file_a s1_commit s2_commit s3_check

# A wildcard-domain link, which every drive's closure may follow: waits.
permutation s1_begin s1_move_a s2_begin s2_wildcard s1_commit s2_commit s3_check

# Under REPEATABLE READ the second cannot see what it would wait for: serialization failure.
permutation s1_begin s1_move_a s2_rr s2_file_a s1_commit s2_commit s3_check
