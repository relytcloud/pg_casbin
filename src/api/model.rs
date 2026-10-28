//! Model management; runs as the extension owner, execute revoked from public.

use crate::catalog::{self, privileged, OrError};
use crate::compile::{self, closure_table, ddl, rule_table, Compiled, COMPILER_VERSION};
use crate::model::Model;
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

fn compile(name: &str, conf: &str, max_hierarchy_level: i32, role_domain_wildcard: Option<&str>) -> Compiled {
    Model::parse(conf)
        .and_then(|m| Compiled::new(name, m, max_hierarchy_level, role_domain_wildcard))
        .unwrap_or_else(|e| error!("cannot compile model \"{name}\": {e}"))
}

fn create_objects(client: &mut SpiClient, name: &str, c: &Compiled) {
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

/// Parses and compiles a Casbin model; creates its rule/closure partitions, indexes,
/// statistics and triggers. Matchers are parsed by casbin-rs and translated to SQL: `&&`,
/// `||`, `!`, comparisons and `in` on r/p fields and literals, role calls (g, g2, ...),
/// keyMatch, and keyMatch2..5, regexMatch, globMatch, ipMatch (via rbac.casbin_match). All five
/// Casbin effects are supported, ordered as in casbin-go. Only policy type p is enforced; p2,
/// p3, ... are stored. eval(), attribute access, role-name matching functions and conditional
/// role links are rejected.
/// max_hierarchy_level: role links followed at most, as in casbin-go.
/// role_domain_wildcard: role links in this domain apply in every domain, like Casbin with a
/// keyMatch domain matching function and '*' links.
#[pg_extern(volatile, security_definer)]
fn create_model(
    conf: &str,
    model: default!(&str, "'default'"),
    max_hierarchy_level: default!(i32, 10),
    role_domain_wildcard: default!(Option<&str>, "NULL"),
) {
    check_name(model);
    let c = compile(model, conf, max_hierarchy_level, role_domain_wildcard);
    privileged(|| {
        Spi::connect_mut(|client| {
            if catalog::exists(client, model) {
                error!("model \"{model}\" already exists");
            }
            let compiled = JsonB(serde_json::to_value(&c).or_error());
            client
                .update(
                    "insert into rbac.model (name, conf, compiled, compiler_version) values ($1, $2, $3, $4)",
                    None,
                    &[model.into(), conf.into(), compiled.into(), COMPILER_VERSION.into()],
                )
                .or_error();
            create_objects(client, model, &c);
        })
    });
    catalog::invalidate();
}

/// Recompiles a model, keeping its rules; fails if they use a type the new model does not define.
#[pg_extern(volatile, security_definer)]
fn alter_model(
    conf: &str,
    model: default!(&str, "'default'"),
    max_hierarchy_level: default!(i32, 10),
    role_domain_wildcard: default!(Option<&str>, "NULL"),
) {
    check_name(model);
    let c = compile(model, conf, max_hierarchy_level, role_domain_wildcard);
    privileged(|| {
        Spi::connect_mut(|client| {
            let exists = !client
                .select("select 1 from rbac.model where name = $1", Some(1), &[model.into()])
                .or_error()
                .is_empty();
            if !exists {
                error!("model \"{model}\" does not exist");
            }
            let undefined = client
                .select(
                    "select string_agg(distinct ptype, ', ') from rbac.rule where model = $1 and ptype <> all($2)",
                    Some(1),
                    &[model.into(), c.ptypes().map(str::to_owned).collect::<Vec<_>>().into()],
                )
                .or_error()
                .first()
                .get_one::<String>()
                .or_error();
            if let Some(pts) = undefined {
                error!("model \"{model}\" has rules of types not defined by the new model: {pts}");
            }
            client
                .update(
                    "create temp table pg_rbac_saved on commit drop as \
                     select id, ptype, v0, v1, v2, v3, v4, v5 from rbac.rule where model = $1",
                    None,
                    &[model.into()],
                )
                .or_error();
            drop_objects(client, model);
            let compiled = JsonB(serde_json::to_value(&c).or_error());
            client
                .update(
                    "update rbac.model set conf = $2, compiled = $3, compiler_version = $4, updated_at = now() \
                     where name = $1",
                    None,
                    &[model.into(), conf.into(), compiled.into(), COMPILER_VERSION.into()],
                )
                .or_error();
            create_objects(client, model, &c);
            client
                .update(
                    format!(
                        "insert into {} (id, ptype, v0, v1, v2, v3, v4, v5) \
                         select id, ptype, v0, v1, v2, v3, v4, v5 from pg_temp.pg_rbac_saved",
                        rule_table(model)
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

/// Drops a model and all of its rules.
#[pg_extern(volatile, security_definer)]
fn drop_model(model: &str) {
    check_name(model);
    privileged(|| {
        Spi::connect_mut(|client| {
            let deleted = client
                .update("delete from rbac.model where name = $1 returning 1", None, &[model.into()])
                .or_error()
                .len();
            if deleted == 0 {
                error!("model \"{model}\" does not exist");
            }
            drop_objects(client, model);
        })
    });
    catalog::invalidate();
}
