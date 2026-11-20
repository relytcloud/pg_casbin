# Creating and dropping models concurrently: each rebuilds view pgcasbin.rule, which ends up over
# exactly the models that remain.

setup
{
  create extension pg_casbin;
  create function new_model(name text) returns void language sql as $f$
    select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
$$, name)
  $f$;
  select new_model('old');
  insert into pgcasbin.rule_old__p (sub, obj, act) values ('alice', 'doc', 'read');
}

teardown
{
  drop function new_model(text);
  drop extension pg_casbin;
}

session s1
step s1_begin { begin; }
step s1_drop { select pgcasbin.drop_model('old'); }
step s1_create { select new_model('a'); }
step s1_add { insert into pgcasbin.rule_a__p (sub, obj, act) values ('alice', 'doc', 'read'); }
step s1_commit { commit; }

session s2
step s2_create { select new_model('b'); }
step s2_add { insert into pgcasbin.rule_b__p (sub, obj, act) values ('bob', 'doc', 'read'); }
step s2_rules { select model, v0 from pgcasbin.rule order by 1, 2; }

permutation s1_begin s1_drop s2_create s1_commit s2_add s2_rules
permutation s1_begin s1_create s1_add s2_create s1_commit s2_add s2_rules
