//! SQL-callable functions; signatures are declared in sql/pg_rbac--1.0.0.sql.

use crate::catalog::{self, privileged, OrError};
use crate::compile::{self, closure_leaf, closure_table, ddl, rule_table, COMPILER_VERSION};
use crate::policy;
use pgrx::prelude::*;
use pgrx::spi::SpiClient;
use pgrx::JsonB;

fn check_name(name: &str) {
    if !compile::valid_model_name(name) {
        error!(
            "invalid model name \"{name}\": use at most 32 lowercase letters, digits and single underscores, \
             starting with a letter"
        );
    }
}

fn compile_or_error(
    name: &str,
    conf: &str,
    max_hierarchy_level: i32,
    role_domain_wildcard: Option<&str>,
) -> compile::Compiled {
    compile::compile(name, conf, max_hierarchy_level, role_domain_wildcard)
        .unwrap_or_else(|e| error!("cannot compile model \"{name}\": {e}"))
}

fn create_objects(client: &mut SpiClient, name: &str, c: &compile::Compiled) {
    for sql in ddl(name, c) {
        client.update(sql.as_str(), None, &[]).or_error();
    }
}

fn drop_objects(client: &mut SpiClient, name: &str) {
    client.update("delete from rbac.subject_level where model = $1", None, &[name.into()]).or_error();
    for t in [rule_table(name), closure_table(name)] {
        client.update(format!("drop table if exists {t}").as_str(), None, &[]).or_error();
    }
}

#[pg_extern(sql = false)]
fn create_model(conf: &str, name: &str, max_hierarchy_level: i32, role_domain_wildcard: Option<&str>) {
    check_name(name);
    let c = compile_or_error(name, conf, max_hierarchy_level, role_domain_wildcard);
    privileged(|| {
        Spi::connect_mut(|client| {
            if catalog::exists(client, name) {
                error!("model \"{name}\" already exists");
            }
            let compiled = JsonB(serde_json::to_value(&c).or_error());
            client
                .update(
                    "insert into rbac.model (name, conf, compiled, compiler_version) values ($1, $2, $3, $4)",
                    None,
                    &[name.into(), conf.into(), compiled.into(), COMPILER_VERSION.into()],
                )
                .or_error();
            create_objects(client, name, &c);
        })
    });
    catalog::invalidate();
}

#[pg_extern(sql = false)]
fn alter_model(conf: &str, name: &str, max_hierarchy_level: i32, role_domain_wildcard: Option<&str>) {
    check_name(name);
    let c = compile_or_error(name, conf, max_hierarchy_level, role_domain_wildcard);
    privileged(|| {
        Spi::connect_mut(|client| {
            let exists = !client
                .select("select 1 from rbac.model where name = $1", Some(1), &[name.into()])
                .or_error()
                .is_empty();
            if !exists {
                error!("model \"{name}\" does not exist");
            }
            let undefined = client
                .select(
                    "select string_agg(distinct ptype, ', ') from rbac.rule where model = $1 and ptype <> all($2)",
                    Some(1),
                    &[name.into(), c.ptypes().map(str::to_owned).collect::<Vec<_>>().into()],
                )
                .or_error()
                .first()
                .get_one::<String>()
                .or_error();
            if let Some(pts) = undefined {
                error!("model \"{name}\" has rules of types not defined by the new model: {pts}");
            }
            client
                .update(
                    "create temp table pg_rbac_saved on commit drop as \
                     select id, ptype, v0, v1, v2, v3, v4, v5 from rbac.rule where model = $1",
                    None,
                    &[name.into()],
                )
                .or_error();
            drop_objects(client, name);
            let compiled = JsonB(serde_json::to_value(&c).or_error());
            client
                .update(
                    "update rbac.model set conf = $2, compiled = $3, compiler_version = $4, updated_at = now() \
                     where name = $1",
                    None,
                    &[name.into(), conf.into(), compiled.into(), COMPILER_VERSION.into()],
                )
                .or_error();
            create_objects(client, name, &c);
            client
                .update(
                    format!(
                        "insert into {} (id, ptype, v0, v1, v2, v3, v4, v5) \
                         select id, ptype, v0, v1, v2, v3, v4, v5 from pg_temp.pg_rbac_saved",
                        rule_table(name)
                    )
                    .as_str(),
                    None,
                    &[],
                )
                .or_error();
            client.update("drop table pg_temp.pg_rbac_saved", None, &[]).or_error();
        })
    });
    catalog::invalidate();
}

#[pg_extern(sql = false)]
fn drop_model(name: &str) {
    check_name(name);
    privileged(|| {
        Spi::connect_mut(|client| {
            let deleted = client
                .update("delete from rbac.model where name = $1 returning 1", None, &[name.into()])
                .or_error()
                .len();
            if deleted == 0 {
                error!("model \"{name}\" does not exist");
            }
            drop_objects(client, name);
        })
    });
    catalog::invalidate();
}

#[pg_extern(sql = false)]
fn enforce(request: Option<Array<&str>>, model: Option<&str>) -> bool {
    let (Some(request), Some(model)) = (request, model) else { return false };
    let vals: Option<Vec<&str>> = request.iter().collect();
    let Some(vals) = vals else { return false };
    privileged(|| {
        let m = catalog::model(model);
        if vals.len() != m.c.request.len() {
            error!("model \"{model}\" expects {} request fields, got {}", m.c.request.len(), vals.len());
        }
        m.check(&vals)
    })
}

#[pg_extern(sql = false)]
fn enforce_set(
    request: Option<Array<&str>>,
    model: Option<&str>,
) -> SetOfIterator<'static, String> {
    let (Some(request), Some(model)) = (request, model) else {
        error!("request and model must not be NULL")
    };
    let vals: Vec<Option<&str>> = request.iter().collect();
    let holes: Vec<usize> = (0..vals.len()).filter(|&i| vals[i].is_none()).collect();
    let [hole] = holes[..] else { error!("exactly one request field must be NULL") };
    let values = privileged(|| {
        let m = catalog::model(model);
        if vals.len() != m.c.request.len() {
            error!("model \"{model}\" expects {} request fields, got {}", m.c.request.len(), vals.len());
        }
        let field = &m.c.request[hole];
        if !m.c.invertible.contains(field) {
            error!("model \"{model}\" cannot enumerate request field \"{field}\"");
        }
        m.set(&vals, hole)
    });
    SetOfIterator::new(values)
}

#[pg_extern(sql = false)]
fn principals(sub: &str, dom: &str, model: &str, gtype: &str) -> Vec<String> {
    privileged(|| {
        let m = catalog::model(model);
        if !m.c.roles.contains_key(gtype) {
            error!("model \"{model}\" has no role definition \"{gtype}\"");
        }
        let wildcard = m.c.wildcard(gtype).unwrap_or(dom);
        let roles = Spi::connect(|client| {
            client
                .select(
                    format!(
                        "select role from {} where member = $1 and dom in ($2, $3) \
                         group by role order by min(depth), role",
                        closure_leaf(model, gtype)
                    )
                    .as_str(),
                    None,
                    &[sub.into(), dom.into(), wildcard.into()],
                )?
                .map(|row| row.get::<String>(1).map(Option::unwrap_or_default))
                .collect::<Result<Vec<_>, _>>()
        })
        .or_error();
        std::iter::once(sub.to_owned()).chain(roles).collect()
    })
}

#[pg_extern(sql = false)]
fn load_policy(
    policy: &str,
    model: &str,
    mode: &str,
    dry_run: bool,
) -> TableIterator<
    'static,
    (name!(ptype, String), name!(added, i64), name!(removed, i64), name!(unchanged, i64)),
> {
    TableIterator::new(policy::load_policy(policy, model, mode, dry_run))
}

#[pg_extern(sql = false)]
fn export_policy(model: &str) -> String {
    policy::export_policy(model)
}

#[no_mangle]
pub extern "C" fn pg_finfo_enforce_support_wrapper() -> &'static pg_sys::Pg_finfo_record {
    const V1: pg_sys::Pg_finfo_record = pg_sys::Pg_finfo_record { api_version: 1 };
    &V1
}

/// Planner support hook; returning NULL tells the planner no special support is offered.
#[no_mangle]
pub extern "C-unwind" fn enforce_support_wrapper(_fcinfo: pg_sys::FunctionCallInfo) -> pg_sys::Datum {
    pg_sys::Datum::from(0usize)
}

#[pg_extern(sql = false)]
fn casbin_match(function: &str, key: &str, pattern: &str) -> bool {
    use casbin::function_map::*;
    match function {
        "keyMatch" => key_match(key, pattern),
        "keyMatch2" => key_match2(key, pattern),
        "keyMatch3" => key_match3(key, pattern),
        "keyMatch4" => key_match4(key, pattern),
        "keyMatch5" => key_match5(key, pattern),
        "regexMatch" => regex_match(key, pattern),
        "globMatch" => glob_match(key, pattern),
        "ipMatch" => ip_match(key, pattern),
        _ => error!("unknown Casbin function {function}"),
    }
}
