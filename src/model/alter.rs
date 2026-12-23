//! pgcasbin.alter_model: changes of a model's config that keep its rules.

use super::cache::invalidate_model_relcache;
use super::lifecycle::{
    check_name, compile, lock_model_table, stored_model, update_model_relations,
};
use super::{Effect, Key, Model};
use crate::EXTSCHEMA;
use crate::roles::{self, Changed};
use pgrx::prelude::*;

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

impl Model {
    /// What `new` changes of this model that alter_model keeps: a definition, the extra columns of
    /// a rule type, or the constraints and hints of a role definition.
    fn changed_by(&self, new: &Model) -> Option<String> {
        let exprs = |model: &'_ Model| -> Vec<String> {
            model.matchers.iter().map(|m| m.expr.clone()).collect()
        };
        changed_definition::<_, 'r'>("request definition", &self.requests, &new.requests)
            .or_else(|| {
                changed_definition::<_, 'p'>("policy definition", &self.policies, &new.policies)
            })
            .or_else(|| changed_definition::<_, 'g'>("role definition", &self.roles, &new.roles))
            .or_else(|| changed_definition::<_, 'e'>("policy effect", &self.effects, &new.effects))
            .or_else(|| changed_definition::<_, 'm'>("matcher", &exprs(self), &exprs(new)))
            .or_else(|| {
                self.ptypes()
                    .find(|ptype| self.extra_columns.get(ptype) != new.extra_columns.get(ptype))
                    .map(|ptype| format!("the extra columns of {ptype}"))
            })
            .or_else(|| {
                self.role_keys()
                    .find(|&g| self.role_flags(g) != new.role_flags(g))
                    .map(|g| format!("the constraints or hints of {g}"))
            })
    }

    /// Whether the tables derived from role definition `g` hold other rows for `new` than for this
    /// model, with the same rules.
    fn derives_differently(&self, new: &Model, g: Key<'g'>) -> bool {
        let ranks_subjects = |model: &Model| model.effects.contains(&Effect::SubjectPriority);
        self.role(g).is_none()
            || self.reflexive_columns(g) != new.reflexive_columns(g)
            || (g == Key::default() && ranks_subjects(self) != ranks_subjects(new))
    }
}

/// Changes a model's config to `conf`, keeping its rules. Definitions may be added (r2, p2, g2,
/// e2, m2, ...), which creates the tables of new rule types, and the `#[pg_casbin.hints]` of
/// request definitions added, changed or dropped, which re-creates the suggested indexes.
/// Existing definitions, extra columns, and the constraints and hints of role definitions must
/// stay as they are.
#[pg_extern(volatile, security_definer)]
fn alter_model(conf: &str, model: default!(&str, "'default'")) -> Result<(), crate::Error> {
    check_name(model)?;
    crate::pg::Spi::privileged_connect_mut(|client| -> Result<(), crate::Error> {
        lock_model_table(client)?;
        let old = stored_model(client, model, "FOR UPDATE")?
            .ok_or_else(|| crate::Error::ModelNotFound(model.to_owned()))?;
        let new = compile(
            model,
            conf,
            old.max_hierarchy_level,
            old.role_domain_wildcard.as_deref(),
        )?;
        if let Some(what) = old.changed_by(&new) {
            return Err(crate::Error::UnsupportedAlteration {
                name: model.to_owned(),
                what,
            });
        }
        client.update(
            &format!("UPDATE {EXTSCHEMA}.model SET conf = $2 WHERE name = $1"),
            None,
            &[model.into(), conf.into()],
        )?;
        Model::forget_cached(model);
        update_model_relations(client, &new)?;
        new.role_keys()
            .filter(|&g| old.derives_differently(&new, g))
            .try_for_each(|g| roles::refresh(client, &new, Changed::RuleType(g.into())))
    })?;
    invalidate_model_relcache();
    Ok(())
}
