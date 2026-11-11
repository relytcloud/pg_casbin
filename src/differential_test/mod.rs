//! Tests run inside Postgres (`cargo pgrx test`): pgcasbin.enforce against casbin-rs and casbin-go
//! on the same models and policies, plus rule tables and closure maintenance. Each file holds a
//! `#[pg_schema] mod tests`, the schema pgrx calls tests in; shared helpers are here.

mod casbin_rs;
mod closure;
mod contexts;
mod inlining;
mod rule_tables;
mod samples;

use casbin::function_map::key_match;
use casbin::{CoreApi, DefaultModel, EnforceContext, Enforcer, StringAdapter};
use itertools::Itertools;
use pgrx::prelude::*;

const ACL: &str = "
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
";

const RBAC: &str = "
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
";

const TENANT: &str = "
[request_definition]
r = sub, tenant, obj, act
[policy_definition]
p = sub, tenant, obj, act, eft, priority
[role_definition]
g = _, _, _
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = (r.tenant == p.tenant || p.tenant == \"*\") && (r.act == p.act || p.act == \"*\") && keyMatch(r.obj, p.obj) && g(r.sub, p.sub, r.tenant)
";

/// RBAC whose objects belong to resource groups (g2).
const RBAC_RESOURCES: &str = "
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
";

const RBAC_DOM: &str = "
[request_definition]
r = sub, dom, obj, act
[policy_definition]
p = sub, dom, obj, act, eft
[role_definition]
g = _, _, _
g2 = _, _
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && g2(r.obj, p.obj) && r.act == p.act
";

/// With `wildcard`, role links in domain '*' apply in every domain (keyMatch domain matching).
fn casbin(conf: &str, policy: &str, wildcard: bool) -> Enforcer {
    pollster::block_on(async {
        let m = DefaultModel::from_str(conf).await.unwrap();
        let mut e = Enforcer::new(m, StringAdapter::new(policy)).await.unwrap();
        if wildcard {
            e.get_role_manager()
                .write()
                .matching_fn(None, Some(key_match));
            e.build_role_links().unwrap();
        }
        e
    })
}

fn literal(v: Option<&str>) -> String {
    v.map_or("null".into(), |v| format!("'{v}'"))
}

fn array(values: &[Option<&str>]) -> String {
    format!(
        "array[{items}]::text[]",
        items = values.iter().map(|v| literal(*v)).join(", ")
    )
}

/// pgcasbin.enforce in every way it can run, inlined or called, its request fields constant, read
/// from a row or taken from a known set; all must agree.
fn pg_enforce(model: &str, request: &[&str]) -> bool {
    pg_enforce_in(model, "", request)
}

/// `pg_enforce` in `enforce_context`, given as SQL arguments: `, '2'` or `, r => 'r2'`.
fn pg_enforce_in(model: &str, enforce_context: &str, request: &[&str]) -> bool {
    let request: Vec<Option<&str>> = request.iter().map(|v| Some(*v)).collect();
    let (inlined, called) = Spi::get_two::<bool, bool>(&format!(
        "select pgcasbin.enforce({a}, '{model}'{enforce_context}), pgcasbin.enforce({a}, '{model}' || ''{enforce_context})",
        a = array(&request)
    ))
    .unwrap();
    assert_eq!(
        inlined, called,
        "inlined and called enforce disagree on {request:?}"
    );
    let enforce = |fields: Vec<String>| {
        format!(
            "pgcasbin.enforce(array[{fields}]::text[], '{model}'{enforce_context})",
            fields = fields.join(", ")
        )
    };
    // Field j as a column of a row (r.fj), as one of a known set (kj.v) or as a literal.
    let call = |column: &dyn Fn(usize) -> Option<String>| {
        enforce(
            (0..request.len())
                .map(|j| column(j).unwrap_or_else(|| literal(request[j])))
                .collect(),
        )
    };
    let n = request.len();
    // A subquery of constants, unlike VALUES, is no known set.
    let row = (0..n)
        .map(|i| format!("{value} as f{i}", value = literal(request[i])))
        .join(", ");
    let calls: Vec<String> = std::iter::once(call(&|j| Some(format!("r.f{j}"))))
        .chain((0..n).map(|i| call(&|j| (j == i).then(|| format!("r.f{j}")))))
        .chain((0..n).filter(|_| n > 1).map(|i| {
            call(&|j| {
                if j == i {
                    Some(format!("r.f{j}"))
                } else {
                    (j == (i + 1) % n).then(|| format!("k{j}.v"))
                }
            })
        }))
        // Each field from a row and the others from scalar subqueries, known only when the
        // query runs, in a plain SELECT's WHERE: the check runs in one of two copies of it.
        .chain((0..n).filter(|_| n > 1).map(|i| {
            let check = call(&|j| {
                Some(if j == i {
                    format!("r.f{j}")
                } else {
                    format!("(select {value})", value = literal(request[j]))
                })
            });
            format!("((select count(*) from (select 1 from (select {row}) r where {check}) g) = 1)")
        }))
        .collect();
    let query = format!(
        "select concat_ws(' ', {calls}) from (select {row}) r{known_sets}",
        calls = calls.join(", "),
        known_sets = (0..n)
            .map(|i| format!(
                ", unnest(array[{value}]) k{i}(v)",
                value = literal(request[i])
            ))
            .join("")
    );
    let want = std::iter::repeat_n(if inlined.unwrap() { "t" } else { "f" }, calls.len()).join(" ");
    for form in ["array", "srf"] {
        Spi::run(&format!("set pgcasbin.candidate_form = '{form}'")).unwrap();
        assert_eq!(
            texts(&query)[0],
            want,
            "enforce of constants and of fields from a row ({form}) disagree on {request:?}"
        );
    }
    Spi::run("reset pgcasbin.candidate_form").unwrap();
    inlined.unwrap()
}

fn cartesian<'a>(domains: &[&[&'a str]]) -> impl Iterator<Item = Vec<&'a str>> {
    domains
        .iter()
        .map(|d| d.iter().copied())
        .multi_cartesian_product()
}

fn setup(name: &str, conf: &str, policy: &str) {
    setup_with(name, conf, policy, None);
}

fn setup_with(name: &str, conf: &str, policy: &str, wildcard: Option<&str>) {
    Spi::run(&format!(
        "select pgcasbin.create_model($c${conf}$c$, '{name}', role_domain_wildcard => {wildcard})",
        wildcard = literal(wildcard)
    ))
    .unwrap();
    load(name, policy);
}

/// Splits a policy line the way Casbin's CSV loader does.
fn parse_csv_line(line: &str) -> Option<Vec<String>> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let finish = |f: &str| {
        let f = f.trim();
        if f.len() >= 2 && f.starts_with('"') && f.ends_with('"') {
            f[1..f.len() - 1].to_owned()
        } else {
            f.to_owned()
        }
    };
    let (mut fields, mut field, mut quoted) = (vec![], String::new(), false);
    for ch in line.chars() {
        match ch {
            ',' if !quoted => fields.push(finish(&std::mem::take(&mut field))),
            '"' => {
                quoted = !quoted;
                field.push(ch);
            }
            _ => field.push(ch),
        }
    }
    fields.push(finish(&field));
    Some(fields)
}

/// Inserts a Casbin policy file into the rule tables, one statement per rule type, keeping file
/// order (it decides priority ties). Missing trailing fields take their default, ''.
fn load(name: &str, policy: &str) {
    let rules = policy.lines().filter_map(parse_csv_line).collect_vec();
    rules.iter().map(|r| &r[0]).unique().for_each(|ptype| {
        let values = rules
            .iter()
            .filter(|r| r[0] == *ptype)
            .map(|r| {
                let fields = r[1..]
                    .iter()
                    .map(|v| format!("'{v}'", v = v.replace('\'', "''")))
                    .join(", ");
                format!("(default, {fields})")
            })
            .join(", ");
        Spi::run(&format!(
            "insert into pgcasbin.rule_{name}__{ptype} values {values}"
        ))
        .unwrap();
    });
}

/// Checks `enforce` against casbin-rs on every request in the cartesian product of `domains`.
fn differential(name: &str, conf: &str, policy: &str, domains: &[&[&str]]) {
    differential_with(name, conf, policy, domains, None);
}

/// Also checks a copy of the model, `<name>_leafy`, whose role definitions are hinted leafy.
fn differential_with(
    name: &str,
    conf: &str,
    policy: &str,
    domains: &[&[&str]],
    wildcard: Option<&str>,
) {
    let leafy = format!("{name}_leafy");
    setup_with(name, conf, policy, wildcard);
    setup_with(&leafy, &leafy_conf(conf), policy, wildcard);
    let e = casbin(conf, policy, wildcard.is_some());
    for request in cartesian(domains) {
        let want = e.enforce(request.clone()).unwrap();
        assert_eq!(pg_enforce(name, &request), want, "enforce {request:?}");
        assert_eq!(
            pg_enforce(&leafy, &request),
            want,
            "enforce {request:?} with leafy roles"
        );
    }
}

/// `conf` with every role definition hinted leafy, on its own hints line or one it has.
fn leafy_conf(conf: &str) -> String {
    let (mut out, mut in_roles, mut pending) = (vec![], false, false);
    for line in conf.lines() {
        let trimmed = line.trim();
        if let Some(hints) = trimmed.strip_prefix("#[pg_casbin.hints]")
            && pending
        {
            out.push(format!(
                "#[pg_casbin.hints] {hints}, leafy",
                hints = hints.trim()
            ));
            pending = false;
            continue;
        }
        if pending && !trimmed.starts_with("#[pg_casbin.") {
            out.push("#[pg_casbin.hints] leafy".to_owned());
            pending = false;
        }
        if trimmed.starts_with('[') {
            in_roles = trimmed == "[role_definition]";
        }
        pending |= in_roles && trimmed.starts_with('g') && trimmed.contains('=');
        out.push(line.to_owned());
    }
    if pending {
        out.push("#[pg_casbin.hints] leafy".to_owned());
    }
    out.join("\n")
}

/// A seeded pseudo-random number generator, so that random tests replay.
struct Rng(u64);

impl Rng {
    /// A number below `n`.
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }

    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len() as u64) as usize]
    }
}

/// The closure rows of every role definition of `model`, as `gtype dom member role depth`.
fn closure_rows(model: &str) -> Vec<String> {
    let m = crate::model::Model::cached(model).unwrap().unwrap();
    let closure_query = m
        .role_keys()
        .map(|g| {
            let dom = m.dom_column(g, "c");
            if m.is_deep(g) {
                return format!(
                    "select concat_ws(' ', '{g}', {dom}, member, path::text) from {table} c",
                    table = m.path_table(g)
                );
            }
            format!(
                "select concat_ws(' ', '{g}', {dom}, member, role, depth) from {table} c",
                table = m.closure_table(g)
            )
        })
        .join(" union all ");
    texts(&format!("{closure_query} order by 1"))
}

fn bools(query: &str) -> bool {
    Spi::get_one::<bool>(query).unwrap().unwrap()
}

fn texts(query: &str) -> Vec<String> {
    Spi::connect(|c| {
        c.select(query, None, &[])
            .unwrap()
            .map(|r| r.get::<String>(1).unwrap().unwrap())
            .collect()
    })
}
