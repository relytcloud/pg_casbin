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
  insert into pgcasbin.rule_isod__g (member, role, dom) values
    ('d', 'root', 'A'), ('f', 'd', 'A'), ('e', 'root', 'A'),
    ('d', 'root', 'B'), ('f', 'd', 'B'), ('e', 'root', 'B'),
    ('x', 'root', '*');
  -- Whether the maintained closure equals the closure computed from the links: a path takes the
  -- domain of its first concrete link and may use wildcard links anywhere.
  create function closure_ok() returns bool language sql as $$
    with recursive paths(member, role, dom, depth) as (
      select member, role, dom, 1 from pgcasbin.rule_isod__g where member <> role
      union
      select p.member, l.role, case when p.dom = '*' then l.dom else p.dom end, p.depth + 1
      from paths p join pgcasbin.rule_isod__g l
        on l.member = p.role and (l.dom = p.dom or l.dom = '*' or p.dom = '*')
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
step s1_move_a { update pgcasbin.rule_isod__g set role = 'e' where (member, role, dom) = ('d', 'root', 'A'); }
step s1_commit { commit; }

session s2
step s2_begin { begin; }
step s2_rr { begin isolation level repeatable read; }
step s2_file_b { insert into pgcasbin.rule_isod__g (member, role, dom) values ('g', 'f', 'B'); }
step s2_file_a { insert into pgcasbin.rule_isod__g (member, role, dom) values ('g', 'f', 'A'); }
step s2_wildcard { insert into pgcasbin.rule_isod__g (member, role, dom) values ('y', 'root', '*'); }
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
