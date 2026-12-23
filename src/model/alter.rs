//! pgcasbin.alter_model: changes of a model's config and options that keep its rules.

use super::cache::invalidate_model_relcache;
use super::lifecycle::{
    check_name, compile, lock_model_table, stored_model, update_model_relations,
};
use super::{Effect, Key, Model, PType};
use crate::EXTSCHEMA;
use crate::roles::{self, Changed, DerivedTable};
use itertools::Itertools;
use pgrx::prelude::*;
use pgrx::spi::SpiClient;
use std::collections::HashSet;

/// The first of `old`'s definitions of section `SECTION`, called a `kind`, that `new` lacks or
/// has another value for.
fn changed_definition<T: PartialEq, const SECTION: char>(
    kind: &str,
    old: &[T],
    new: &[T],
) -> Option<String> {
    Key::<SECTION>::all()
        .zip(old)
        .zip(new.iter().map(Some).chain(std::iter::repeat(None)))
        .find(|&((_, old), new)| new != Some(old))
        .map(|((key, _), _)| format!("{kind} {key}"))
}

/// Brings the constraints of `table` from `old` to `new`, each a name and a definition; None if
/// they are the same.
fn alter_constraints_stmt(
    table: &str,
    old: &[(String, String)],
    new: &[(String, String)],
) -> Option<String> {
    let dropped = old
        .iter()
        .map(|(name, _)| format!("DROP CONSTRAINT {name}"));
    let added = new
        .iter()
        .map(|(name, definition)| format!("ADD CONSTRAINT {name} {definition}"));
    (old != new).then(|| {
        format!(
            "ALTER TABLE {table} {actions}",
            actions = dropped.chain(added).join(", ")
        )
    })
}

impl Model {
    /// What `new` changes of this model that its rule tables are made for: a policy or role
    /// definition, the extra columns of a rule type, or hint deep of a role definition.
    fn changed_by(&self, new: &Model) -> Option<String> {
        changed_definition::<_, 'p'>("policy definition", &self.policies, &new.policies)
            .or_else(|| changed_definition::<_, 'g'>("role definition", &self.roles, &new.roles))
            .or_else(|| {
                self.ptypes()
                    .find(|ptype| self.extra_columns.get(ptype) != new.extra_columns.get(ptype))
                    .map(|ptype| format!("the extra columns of {ptype}"))
            })
            .or_else(|| {
                self.role_keys()
                    .find(|&g| self.is_deep(g) != new.is_deep(g))
                    .map(|g| format!("hint deep of {g}"))
            })
    }

    /// Whether the tables derived from role definition `g` hold other rows for `new` than for this
    /// model, with the same rules.
    fn derives_differently(&self, new: &Model, g: Key<'g'>) -> bool {
        let ranks_subjects = |model: &Model| model.effects.contains(&Effect::SubjectPriority);
        let flags = |model: &Model| model.role_flags.get(&g).copied().unwrap_or_default();
        self.role(g).is_none()
            || self.max_hierarchy_level != new.max_hierarchy_level
            || self.wildcard(g) != new.wildcard(g)
            || flags(self) != flags(new)
            || self.reflexive_columns(g) != new.reflexive_columns(g)
            || (g == Key::default() && ranks_subjects(self) != ranks_subjects(new))
    }

    /// Statements that bring this model's tables to the constraints `new` gives them, and drop the
    /// derived tables it no longer has.
    fn alter_stmt_iter(&self, new: &Model) -> impl Iterator<Item = String> {
        let constraints = self.role_keys().flat_map(|g| {
            [
                alter_constraints_stmt(
                    &new.rule_table(g).to_string(),
                    &self.link_constraints(g),
                    &new.link_constraints(g),
                ),
                alter_constraints_stmt(
                    &DerivedTable::Closure(new, g).to_string(),
                    &self.closure_constraints(g),
                    &new.closure_constraints(g),
                ),
            ]
        });
        let derived: HashSet<String> = new.derived_table_iter().map(|t| t.to_string()).collect();
        let dropped = self
            .derived_table_iter()
            .map(|table| table.to_string())
            .filter(move |table| !derived.contains(table))
            .map(|table| Some(format!("DROP TABLE {table}")));
        constraints
            .chain(dropped)
            .flatten()
            .collect_vec()
            .into_iter()
    }
}

/// Brings the relations of model `old` in line with `new`, a change of it that `alter_model`
/// makes, keeping their rows.
pub(super) fn alter_model_relations(
    client: &mut SpiClient,
    old: &Model,
    new: &Model,
) -> Result<(), crate::Error> {
    old.alter_stmt_iter(new)
        .try_for_each(|stmt| client.update(&stmt, None, &[]).map(drop))?;
    update_model_relations(client, new)
}

/// Changes a model's config to `conf` and its options, keeping its rules; NULL keeps what is
/// stored, and role_domain_wildcard '' removes the wildcard domain. Request definitions, policy
/// effects and matchers may be added, changed and dropped, as may the hints of request
/// definitions, and constraint tree and hint leafy of role definitions; policy and role
/// definitions may be added, which creates their tables. The policy and role definitions there
/// are, their extra columns and hint deep must stay as they are.
#[pg_extern(volatile, security_definer)]
fn alter_model(
    conf: Option<&str>,
    model: default!(&str, "'default'"),
    max_hierarchy_level: default!(Option<i32>, "NULL"),
    role_domain_wildcard: default!(Option<&str>, "NULL"),
) -> Result<(), crate::Error> {
    check_name(model)?;
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), crate::Error> {
        lock_model_table(client)?;
        let (old, old_conf) = stored_model(client, model, "FOR UPDATE")?
            .ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
        let conf = conf.unwrap_or(&old_conf);
        let max_hierarchy_level = max_hierarchy_level.unwrap_or(old.max_hierarchy_level);
        let role_domain_wildcard = match role_domain_wildcard {
            Some("") => None,
            Some(wildcard) => Some(wildcard),
            None => old.role_domain_wildcard.as_deref(),
        };
        let new = compile(model, conf, max_hierarchy_level, role_domain_wildcard)?;
        if let Some(what) = old.changed_by(&new) {
            return Err(crate::Error::UnsupportedAlteration {
                name: model.to_owned(),
                what,
            });
        }
        client.update(
            &format!(
                "UPDATE {EXTSCHEMA}.model
                SET conf = $2, options = pg_catalog.jsonb_strip_nulls(pg_catalog.jsonb_build_object(
                    'max_hierarchy_level', $3::int, 'role_domain_wildcard', $4::text))
                WHERE name = $1"
            ),
            None,
            &[
                model.into(),
                conf.into(),
                max_hierarchy_level.into(),
                role_domain_wildcard.into(),
            ],
        )?;
        Model::forget_cached(model);
        alter_model_relations(client, &old, &new)?;
        new.role_keys()
            .filter(|&g| old.derives_differently(&new, g))
            .try_for_each(|g| roles::refresh(client, &new, Changed::RuleType(PType::G(g))))
    })?;
    invalidate_model_relcache();
    Ok(())
}
