# With pgcasbin.defer_maintenance, transactions change role links without waiting for each other and
# update the closure when they commit, each seeing the links committed before it.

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
  insert into pgcasbin.rule_iso__g (member, role) values ('d', 'root'), ('f', 'd');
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
       from pgcasbin._role_closure_iso__g where depth > 0)
    from (select member, role, min(depth) depth from paths where member <> role group by 1, 2) c
  $$;
}

teardown
{
  drop function closure_ok();
  drop extension pg_casbin;
}

session s1
setup { set pgcasbin.defer_maintenance = on; }
step s1_begin { begin; }
step s1_link { insert into pgcasbin.rule_iso__g (member, role) values ('a', 'b'); }
step s1_unlink { delete from pgcasbin.rule_iso__g where (member, role) = ('d', 'root'); }
step s1_commit { commit; }

session s2
setup { set pgcasbin.defer_maintenance = on; }
step s2_begin { begin; }
step s2_rr { begin isolation level repeatable read; }
step s2_link { insert into pgcasbin.rule_iso__g (member, role) values ('b', 'root'); }
step s2_file { insert into pgcasbin.rule_iso__g (member, role) values ('f2', 'f'); }
step s2_commit { commit; }

session s3
step s3_link { insert into pgcasbin.rule_iso__g (member, role) values ('b', 'd'); }
step s3_check { select closure_ok(), pgcasbin.has_link('a', 'root', model => 'iso') as a_reaches_root, pgcasbin.has_link('f2', 'root', model => 'iso') as f2_reaches_root; }

# a -> b and b -> root: neither statement waits, and the later commit links a to root.
permutation s1_begin s1_link s2_begin s2_link s1_commit s2_commit s3_check
permutation s1_begin s1_link s2_begin s2_link s2_commit s1_commit s3_check

# A file added below a folder that another transaction detaches.
permutation s1_begin s1_unlink s2_begin s2_file s1_commit s2_commit s3_check
permutation s1_begin s1_unlink s2_begin s2_file s2_commit s1_commit s3_check

# A writer that maintains at once waits for neither, and deferred commits see its links.
permutation s1_begin s1_link s3_link s1_commit s3_check

# Under REPEATABLE READ the later commit cannot see the links the earlier one added.
permutation s1_begin s1_link s2_rr s2_link s1_commit s2_commit s3_check
