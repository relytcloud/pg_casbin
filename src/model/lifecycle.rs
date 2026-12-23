//! pgcasbin.create_model, drop_model and refresh_model, and the tables of a replicated model.
//! alter_model is in `alter`.

use super::alter::alter_model_relations;
use super::cache::invalidate_model_relcache;
use super::{DEFAULT_MAX_HIERARCHY_LEVEL, Model};
use crate::EXTSCHEMA;
use itertools::Itertools;
use pgrx::prelude::*;
use pgrx::spi::{SpiClient, SpiTupleTable};

/// Selects model $1's conf, max_hierarchy_level and role_domain_wildcard, NULL where `options`
/// leaves them unset.
pub(super) fn stored_model_query(locking_clause: &str) -> String {
    format!(
        "SELECT m.conf, (m.options->>'max_hierarchy_level')::int, m.options->>'role_domain_wildcard'
        FROM {EXTSCHEMA}.model m WHERE m.name = $1 {locking_clause}"
    )
}

/// Model names: at most 32 lowercase letters, digits and single underscores, starting with a
/// letter, so they can be part of table names.
pub(super) fn check_name(name: &str) -> Result<(), crate::Error> {
    let bytes = name.as_bytes();
    let valid = name.len() <= 32
        && bytes.first().is_some_and(u8::is_ascii_lowercase)
        && !name.ends_with('_')
        && !name.contains("__")
        && bytes
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_');
    valid.ok_or_else(|| crate::Error::InvalidModelName(name.to_owned()))
}

/// Parses and compiles a Casbin model; creates its rule tables, views, derived tables, indexes,
/// statistics and triggers. Matchers are parsed by casbin-rs and translated to SQL: `&&`,
/// `||`, `!`, comparisons and `in` on r/p fields and literals, role calls (g, g2, ...),
/// keyMatch, and keyMatch2..5, regexMatch, globMatch, ipMatch (evaluated by casbin-rs through
/// SQL functions such as pgcasbin.key_match2). All five Casbin effects are supported, ordered as in
/// casbin-go. Sections may hold several definitions (r2, p2, e2, m2, ...), chosen per enforce()
/// call. eval(), attribute access, role-name matching functions and conditional role links are
/// rejected.
/// max_hierarchy_level: role links followed at most, as in casbin-go.
/// role_domain_wildcard: role links in this domain apply in every domain, like Casbin with a
/// keyMatch domain matching function and '*' links.
#[pg_extern(volatile, security_definer)]
fn create_model(
    conf: &str,
    model: default!(&str, "'default'"),
    max_hierarchy_level: default!(i32, 10),
    role_domain_wildcard: default!(Option<&str>, "NULL"),
) -> Result<(), crate::Error> {
    check_name(model)?;
    let compiled = compile(model, conf, max_hierarchy_level, role_domain_wildcard)?;
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), crate::Error> {
        lock_model_table(client)?;
        let inserted = client
            .update(
                &format!(
                    "INSERT INTO {EXTSCHEMA}.model (name, conf, options)
                    VALUES ($1, $2, pg_catalog.jsonb_strip_nulls(pg_catalog.jsonb_build_object(
                        'max_hierarchy_level', $3::int, 'role_domain_wildcard', $4::text)))
                    ON CONFLICT (name) DO NOTHING
                    RETURNING 1"
                ),
                None,
                &[
                    model.into(),
                    conf.into(),
                    max_hierarchy_level.into(),
                    role_domain_wildcard.into(),
                ],
            )?
            .len();
        (inserted > 0).ok_or_else(|| crate::Error::ModelExists(model.to_owned()))?;
        create_model_relations(client, &compiled, true)
    })?;
    invalidate_model_relcache();
    Ok(())
}

/// Model `name` compiled from a conf and options a user gives.
pub(super) fn compile(
    name: &str,
    conf: &str,
    max_hierarchy_level: i32,
    role_domain_wildcard: Option<&str>,
) -> Result<Model, crate::Error> {
    let compiled = Model::try_new(name, conf, max_hierarchy_level, role_domain_wildcard).map_err(
        |source| crate::Error::Config {
            name: name.to_owned(),
            source,
        },
    )?;
    for (ptype, columns) in &compiled.extra_columns {
        crate::pg::is_column_list(columns).ok_or_else(|| crate::Error::InvalidExtraColumns {
            ptype: ptype.to_string(),
            columns: columns.clone(),
        })?;
    }
    Ok(compiled)
}

/// Creates `model`'s tables, views and suggested indexes, with the rows a new model starts with
/// if `seed`.
fn create_model_relations(
    client: &mut SpiClient,
    model: &Model,
    seed: bool,
) -> Result<(), crate::Error> {
    // Seeded before indexes are built, which estimate the tables' sizes.
    let seeds = model.seed_stmt_iter().filter(|_| seed);
    for sql in model
        .create_stmt_iter()
        .chain(seeds)
        .chain(model.create_suggested_index_stmt_iter())
    {
        client.update(sql.as_str(), None, &[])?;
    }
    create_rule_view(client)?;
    grant_model_relations(client, &model.name)?;
    record_dependencies_on_model(client, &model.name)
}

/// Brings the relations of `model` in line with it, keeping their rows: creates the rule and
/// derived tables it lacks, and re-creates its suggested indexes and statistics, its view and its
/// grants.
pub(super) fn update_model_relations(
    client: &mut SpiClient,
    model: &Model,
) -> Result<(), crate::Error> {
    let drop_stmt = client
        .select(model.drop_suggested_indexes_query().as_str(), Some(1), &[])?
        .first()
        .get_one::<&str>()?;
    let rule_tables = model.ptypes().map(|ptype| {
        (
            model.rule_table(ptype).to_string(),
            model.create_rule_table_stmt_iter(ptype).join("; "),
        )
    });
    let derived_tables = model
        .derived_table_iter()
        .map(|table| (table.to_string(), table.create_stmt()));
    let (tables, create_stmts): (Vec<_>, Vec<_>) = rule_tables.chain(derived_tables).unzip();
    // A model's tables are its own, not members of the extension, also when an upgrade script
    // refreshes it.
    // SAFETY: Postgres globals, used by this backend's thread only.
    unsafe {
        crate::pg::scope(
            (
                &raw mut pg_sys::creating_extension,
                &raw mut pg_sys::CurrentExtensionObject,
            ),
            (false, pg_sys::InvalidOid),
            || {
                let create_stmt = client
                    .select(
                        "SELECT pg_catalog.string_agg(s, '; ' ORDER BY n)
                        FROM ROWS FROM (pg_catalog.unnest($1::text[]), pg_catalog.unnest($2::text[]))
                            WITH ORDINALITY u(t, s, n)
                        WHERE pg_catalog.to_regclass(t) IS NULL",
                        Some(1),
                        &[tables.into(), create_stmts.into()],
                    )?
                    .first()
                    .get_one::<&str>()?;
                [create_stmt, drop_stmt]
                    .into_iter()
                    .flatten()
                    .try_for_each(|stmt| client.update(stmt, None, &[]).map(drop))?;
                model
                    .create_suggested_index_stmt_iter()
                    .try_for_each(|stmt| client.update(&stmt, None, &[]).map(drop))?;
                client.update(&model.create_view_stmt(), None, &[])?;
                create_rule_view(client)?;
                grant_model_relations(client, &model.name)?;
                record_dependencies_on_model(client, &model.name)
            },
        )
    }
}

/// Grants the tables and views of model `name` to roles pgcasbin_reader and pgcasbin_writer.
fn grant_model_relations(client: &mut SpiClient, name: &str) -> Result<(), crate::Error> {
    let grant_stmt = client
        .select(&Model::grant_stmt_query(name), Some(1), &[])?
        .first()
        .get_one::<&str>()?;
    if let Some(grant_stmt) = grant_stmt {
        client.update(grant_stmt, None, &[])?;
    }
    Ok(())
}

/// Drops the tables and views of model `name`, whose row of pgcasbin.model is gone.
fn drop_model_relations(client: &mut SpiClient, name: &str) -> Result<(), crate::Error> {
    create_rule_view(client)?;
    client.update(
        &format!("DROP VIEW IF EXISTS {EXTSCHEMA}.rule_{name}"),
        None,
        &[],
    )?;
    let drop_stmt = client
        .select(
            &Model::tables_query(
                name,
                "'DROP TABLE ' || pg_catalog.string_agg(oid::pg_catalog.regclass::text, ', ')",
            ),
            Some(1),
            &[],
        )?
        .first()
        .get_one::<&str>()?;
    if let Some(drop_stmt) = drop_stmt {
        client.update(drop_stmt, None, &[])?;
    }
    Ok(())
}

/// Model `name` compiled from its row of pgcasbin.model, read with `locking_clause`, and its
/// conf.
pub(super) fn stored_model(
    client: &mut SpiClient,
    name: &str,
    locking_clause: &str,
) -> Result<Option<(Model, String)>, crate::Error> {
    let stored = client.update(&stored_model_query(locking_clause), Some(1), &[name.into()])?;
    compile_stored(name, stored)
}

/// Model `name` compiled from the row `stored_model_query` selected, if any, and its conf.
pub(super) fn compile_stored(
    name: &str,
    stored: SpiTupleTable,
) -> Result<Option<(Model, String)>, crate::Error> {
    if stored.is_empty() {
        return Ok(None);
    }
    let (conf, level, wildcard) = stored.first().get_three::<String, i32, String>()?;
    let conf = conf.unwrap_or_default();
    let model = compile_row(name, &conf, level, wildcard.as_deref())?;
    Ok(Some((model, conf)))
}

/// Model `name` compiled from the conf and options of a row of pgcasbin.model.
fn compile_row(
    name: &str,
    conf: &str,
    max_hierarchy_level: Option<i32>,
    role_domain_wildcard: Option<&str>,
) -> Result<Model, crate::Error> {
    Model::try_new(
        name,
        conf,
        max_hierarchy_level.unwrap_or(DEFAULT_MAX_HIERARCHY_LEVEL),
        role_domain_wildcard,
    )
    .map_err(|source| crate::Error::Config {
        name: name.to_owned(),
        source,
    })
}

/// The model of a row of pgcasbin.model a trigger is fired for.
fn compile_trigger_row(row: &PgHeapTuple<'_, AllocatedByPostgres>) -> Result<Model, crate::Error> {
    let name = row.get_by_name::<String>("name").ok().flatten();
    let conf = row.get_by_name::<String>("conf").ok().flatten();
    let options = row.get_by_name::<pgrx::JsonB>("options").ok().flatten();
    let option = |key: &str| options.as_ref().and_then(|options| options.0.get(key));
    compile_row(
        &name.expect("model rows have a name"),
        &conf.unwrap_or_default(),
        option("max_hierarchy_level").and_then(|level| i32::try_from(level.as_i64()?).ok()),
        option("role_domain_wildcard").and_then(|wildcard| wildcard.as_str()),
    )
}

/// On a logical replication subscriber, creates the tables of a model whose row of pgcasbin.model
/// is replicated, adds those it lacks when the row changes, or drops them with it; the
/// subscription copies their rows once refreshed. Its trigger is enabled for replicas only, as
/// create_model, alter_model and drop_model do this on the primary.
#[pg_trigger(
    sql = "CREATE FUNCTION \"_model_changed\"() RETURNS TRIGGER LANGUAGE c AS 'MODULE_PATHNAME', '@FUNCTION_NAME@';"
)]
fn model_changed<'a>(
    trigger: &'a PgTrigger<'a>,
) -> Result<Option<PgHeapTuple<'a, AllocatedByPostgres>>, crate::Error> {
    let (old, new) = (trigger.old(), trigger.new());
    let old = old.as_ref().map(compile_trigger_row).transpose()?;
    let new = new.as_ref().map(compile_trigger_row).transpose()?;
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), crate::Error> {
        match (old, new) {
            (None, Some(new)) => create_model_relations(client, &new, false),
            (Some(old), Some(new)) => {
                Model::forget_cached(&new.name);
                alter_model_relations(client, &old, &new)
            }
            (Some(old), None) => drop_model_relations(client, &old.name),
            (None, None) => Ok(()),
        }
    })?;
    invalidate_model_relcache();
    Ok(None)
}

/// Makes DROP EXTENSION drop model `name`'s tables and views and pgcasbin.rule. They are not
/// members of the extension, so pg_dump dumps them, without this dependency, which refresh_model
/// adds back.
fn record_dependencies_on_model(client: &mut SpiClient, name: &str) -> Result<(), crate::Error> {
    let extension = pg_sys::ObjectAddress {
        classId: pg_sys::ExtensionRelationId,
        objectId: unsafe { pg_sys::get_extension_oid(c"pg_casbin".as_ptr(), false) },
        objectSubId: 0,
    };
    client
        .select(
            &format!(
                "SELECT r.oid FROM ({tables} UNION ALL SELECT pg_catalog.to_regclass($1)
                    UNION ALL SELECT pg_catalog.to_regclass('{EXTSCHEMA}.rule')) r(oid)
                WHERE r.oid IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM pg_catalog.pg_depend d
                    WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.objid = r.oid
                    AND d.refclassid = 'pg_catalog.pg_extension'::pg_catalog.regclass)",
                tables = Model::tables_query(name, "oid::pg_catalog.regclass")
            ),
            None,
            &[format!("{EXTSCHEMA}.rule_{name}").into()],
        )?
        .try_for_each(|row| {
            let relation = pg_sys::ObjectAddress {
                classId: pg_sys::RelationRelationId,
                objectId: row.get::<pg_sys::Oid>(1)?.unwrap_or_default(),
                objectSubId: 0,
            };
            unsafe {
                pg_sys::recordDependencyOn(
                    &relation,
                    &extension,
                    pg_sys::DependencyType::DEPENDENCY_AUTO,
                )
            };
            Ok::<_, pgrx::spi::SpiError>(())
        })?;
    Ok(())
}

/// Makes transactions that change pgcasbin.model run in turn until commit: each rebuilds view
/// pgcasbin.rule from the models it sees, so it must see the ones before it.
pub(super) fn lock_model_table(client: &mut SpiClient) -> Result<(), crate::Error> {
    client.update(
        &format!("LOCK TABLE {EXTSCHEMA}.model IN SHARE ROW EXCLUSIVE MODE"),
        None,
        &[],
    )?;
    Ok(())
}

/// Creates or replaces view pgcasbin.rule over the views of the models in pgcasbin.model.
fn create_rule_view(client: &mut SpiClient) -> Result<(), crate::Error> {
    let create_stmt = client
        .select(&Model::create_rule_view_query(), Some(1), &[])?
        .first()
        .get_one::<&str>()?
        .expect("an aggregate selects a row");
    client.update(create_stmt, None, &[])?;
    Ok(())
}

/// Drops a model and all of its rules.
#[pg_extern(volatile, security_definer)]
fn drop_model(model: &str) -> Result<(), crate::Error> {
    check_name(model)?;
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), crate::Error> {
        lock_model_table(client)?;
        let deleted = client
            .update(
                &format!("delete from {EXTSCHEMA}.model where name = $1 returning 1"),
                None,
                &[model.into()],
            )?
            .len();
        (deleted > 0).ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
        drop_model_relations(client, model)
    })?;
    invalidate_model_relcache();
    Ok(())
}

/// The tables of model `model`, rule and derived, which a logical replication publication of it
/// lists.
#[pg_extern(
    stable,
    parallel_safe,
    sql = "CREATE FUNCTION \"model_tables\"(\"model\" text) RETURNS SETOF regclass STABLE PARALLEL SAFE STRICT LANGUAGE c AS 'MODULE_PATHNAME', '@FUNCTION_NAME@';"
)]
fn model_tables(model: &str) -> Result<SetOfIterator<'static, pg_sys::Oid>, crate::Error> {
    let tables = pgrx::spi::Spi::connect(|client| {
        let query = format!(
            "{tables} ORDER BY relname",
            tables = Model::tables_query(model, "oid")
        );
        client
            .select(&query, None, &[])?
            .map(|row| row.get::<pg_sys::Oid>(1).map(Option::unwrap_or_default))
            .collect::<Result<Vec<_>, _>>()
    })?;
    Ok(SetOfIterator::new(tables))
}

/// Compiles a model from its stored conf and options with the installed pg_casbin, adds missing
/// materialized tables, re-creates the indexes and statistics derived from it and rebuilds its role
/// closures. Rules are kept.
#[pg_extern(volatile, security_definer)]
fn refresh_model(model: &str) -> Result<(), crate::Error> {
    check_name(model)?;
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), crate::Error> {
        lock_model_table(client)?;
        let (compiled, _) = stored_model(client, model, "FOR UPDATE")?
            .ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
        Model::forget_cached(model);
        update_model_relations(client, &compiled)?;
        crate::roles::refresh(client, &compiled, crate::roles::Changed::Model)
    })?;
    invalidate_model_relcache();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_names() {
        assert!(check_name("docs_v2").is_ok());
        for bad in ["", "Docs", "a__b", "a_", "1a", "a-b"] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
    }
}
