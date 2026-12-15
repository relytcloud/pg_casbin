-- pgcasbin.enforce() wrapped in functions of the application, which check the session's role.
set max_parallel_workers_per_gather = 0;

select pgcasbin.create_model($$
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[role_definition]
g = _, _
g2 = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act
$$, 'udf');

-- 2000 documents, 20 in each of folders f0 .. f99.
create table doc (id text primary key, folder text not null, title text);
insert into doc select 'd' || i, 'f' || i % 100, 'title ' || i from generate_series(1, 2000) i;
insert into pgcasbin.rule_udf__g2 (member, role) select id, folder from doc;
insert into pgcasbin.rule_udf__g (member, role) values ('udf_alice', 'staff'), ('udf_bob', 'staff');
insert into pgcasbin.rule_udf__p (sub, obj, act) values
  ('staff', 'f1', 'read'),
  ('udf_alice', 'f2', 'read'), ('udf_alice', 'f2', 'write'),
  ('udf_bob', 'd7', 'read');
-- Other users read 5 folders each.
insert into pgcasbin.rule_udf__p (sub, obj, act)
  select 'o' || u, 'f' || (u * 7 + j * 13) % 100, 'read'
  from generate_series(1, 500) u, generate_series(1, 5) j;
analyze doc;
analyze pgcasbin.rule_udf__p, pgcasbin.rule_udf__g, pgcasbin.rule_udf__g2;
analyze pgcasbin._role_closure_udf__g, pgcasbin._role_closure_udf__g2;

create function i_can_do(obj text, act text) returns bool language sql stable
  return pgcasbin.enforce(array[current_user::text, obj, act], 'udf');
-- A wrapper of the wrapper.
create function i_can_read(obj text) returns bool language sql stable
  return i_can_do(obj, 'read');
-- The body as a string.
create function i_can_do_string_body(obj text, act text) returns bool language sql stable
  as $$ select pgcasbin.enforce(array[current_user::text, obj, act], 'udf') $$;
-- NULL for a NULL argument, where enforce gives false.
create function i_can_do_strict(obj text, act text) returns bool language sql stable strict
  return pgcasbin.enforce(array[current_user::text, obj, act], 'udf');
create function i_can_do_plpgsql(obj text, act text) returns bool language plpgsql stable as $$
begin
  return pgcasbin.enforce(array[current_user::text, obj, act], 'udf');
end
$$;
create function i_can_do_plpgsql_if(obj text, act text) returns text language plpgsql stable as $$
begin
  if pgcasbin.enforce(array[current_user::text, obj, act], 'udf') then
    return 'yes';
  end if;
  return 'no';
end
$$;
create function my_docs() returns setof doc language sql stable
  as $$ select * from doc where pgcasbin.enforce(array[current_user::text, id, 'read'], 'udf') $$;

-- Whether a line of the plan of `query` is like `pattern`.
create function plan_has(query text, pattern text) returns bool language plpgsql as $$
declare
  plan_line text;
begin
  for plan_line in execute 'explain (costs off) ' || query loop
    if plan_line like pattern then
      return true;
    end if;
  end loop;
  return false;
end
$$;
-- Whether the plan of `query` calls pgcasbin.enforce() or a wrapper of it per row.
create function calls_per_row(query text) returns bool language sql
  return plan_has(query, '%Filter: %pgcasbin.enforce(%') or plan_has(query, '%Filter: %i_can_%');
-- Whether the plan of `query` can look the documents the role may read up by key.
create function starts_from_allowed(query text) returns bool language sql
  return plan_has(query, '%Index Cond: (id = ANY (CASE WHEN %');

create role udf_alice;
create role udf_bob;
grant select on doc to udf_alice, udf_bob;

set role udf_bob;
-- One request, in SQL and in PL/pgSQL expressions.
select i_can_do('d7', 'read') as d7, i_can_do('d8', 'read') as d8, i_can_do(null, 'read') as no_obj,
       i_can_read('d1') as d1, i_can_do_string_body('d7', 'write') as d7_write,
       i_can_do_strict('d7', 'read') as strict, i_can_do_strict(null, 'read') as strict_no_obj;
select i_can_do_plpgsql('d7', 'read') as d7, i_can_do_plpgsql('d8', 'read') as d8,
       i_can_do_plpgsql(null, 'read') as no_obj, i_can_do_plpgsql_if('d7', 'read') as d7_if,
       i_can_do_plpgsql_if('d8', 'read') as d8_if;
do $$
begin
  raise notice 'd1: %, d2: %', pgcasbin.enforce(array[current_user::text, 'd1', 'read'], 'udf'),
    pgcasbin.enforce(array[current_user::text, 'd2', 'read'], 'udf');
end
$$;

-- The documents each role may read, through each wrapper.
select (select count(*) from doc where i_can_do(id, 'read')) as sql,
       (select count(*) from doc where i_can_read(id)) as nested,
       (select count(*) from doc where i_can_do_string_body(id, 'read')) as string_body,
       (select count(*) from doc where i_can_do_strict(id, 'read')) as strict,
       (select count(*) from doc where i_can_do_plpgsql(id, 'read')) as plpgsql,
       (select count(*) from my_docs()) as set_returning;
select id from doc where i_can_read(id) order by title limit 3;
set role udf_alice;
select (select count(*) from doc where i_can_do(id, 'read')) as sql,
       (select count(*) from doc where i_can_read(id)) as nested,
       (select count(*) from doc where i_can_do_string_body(id, 'read')) as string_body,
       (select count(*) from doc where i_can_do_strict(id, 'read')) as strict,
       (select count(*) from doc where i_can_do_plpgsql(id, 'read')) as plpgsql,
       (select count(*) from my_docs()) as set_returning;
select id, i_can_do(id, 'write') as writable from doc where id in ('d1', 'd2', 'd3') order by id;

-- Which wrappers still run per row.
select calls_per_row($$select * from doc where i_can_do(id, 'read')$$) as sql,
       calls_per_row($$select * from doc where i_can_read(id)$$) as nested,
       calls_per_row($$select * from doc where i_can_do_string_body(id, 'read')$$) as string_body,
       calls_per_row($$select * from doc where i_can_do_strict(id, 'read')$$) as strict,
       calls_per_row($$select * from doc where i_can_do_plpgsql(id, 'read')$$) as plpgsql,
       calls_per_row($$select * from my_docs()$$) as set_returning;
-- Which queries look the few documents the role may read up by key.
select starts_from_allowed($$select * from doc where i_can_do(id, 'read')$$) as scan,
       starts_from_allowed($$select id from doc where i_can_read(id) order by title limit 3$$) as top_k;

-- `current_user` is a name, and uncast makes the request an array of names cast to text[].
select count(*) from doc where pgcasbin.enforce(array[current_user, id, 'read'], 'udf');
select calls_per_row($$select * from doc where pgcasbin.enforce(array[current_user, id, 'read'], 'udf')$$);

-- A prepared statement follows the role and a new definition of the wrapper.
reset role;
prepare readable as select count(*) from doc where i_can_read(id);
set plan_cache_mode = force_generic_plan;
set role udf_bob;
execute readable;
set role udf_alice;
execute readable;
reset role;
create or replace function i_can_read(obj text) returns bool language sql stable
  return i_can_do(obj, 'write');
set role udf_alice;
execute readable;
reset role;
create or replace function i_can_read(obj text) returns bool language sql stable
  return i_can_do(obj, 'read');
deallocate readable;
reset plan_cache_mode;

-- A wrapper as a row-level security policy.
alter table doc enable row level security;
create policy doc_read on doc for select using (i_can_read(id));
set role udf_bob;
select count(*) from doc;
select id from doc order by title limit 3;
select calls_per_row($$select * from doc$$) as per_row,
       starts_from_allowed($$select id from doc order by title limit 3$$) as top_k;
reset role;

drop function my_docs;
drop table doc;
drop function i_can_read, i_can_do, i_can_do_string_body, i_can_do_strict, i_can_do_plpgsql,
  i_can_do_plpgsql_if, calls_per_row, starts_from_allowed, plan_has;
drop role udf_alice;
drop role udf_bob;
select pgcasbin.drop_model('udf');
