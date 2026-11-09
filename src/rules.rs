//! Role queries after Casbin's management API. Rules themselves are rows of the rule tables, which
//! are read and written with SQL; the change trigger that keeps closures current is in `roles`.

use crate::Error;
use crate::model::Model;
use pgrx::prelude::*;

/// HasLink: member reaches role directly or through other roles (in domain dom).
///   select p.* from pgcasbin.rule_docs__p p where pgcasbin.has_link('alice', p.sub, model => 'docs');
#[pg_extern(stable)]
fn has_link(
    member: &str,
    role: &str,
    dom: default!(&str, "''"),
    gtype: default!(&str, "'g'"),
    model: default!(&str, "'default'"),
) -> Result<bool, Error> {
    if member == role {
        return Ok(true);
    }
    let m = Model::new_from_cached(model)?.ok_or_else(|| Error::ModelNotFound(model.to_owned()))?;
    let g = gtype
        .parse()
        .ok()
        .filter(|&g| m.role(g).is_some())
        .ok_or_else(|| Error::UnknownRoleDefinition {
            model: model.to_owned(),
            gtype: gtype.to_owned(),
        })?;
    let wildcard = m.wildcard(g).unwrap_or(dom);
    let allowed = Spi::connect(|client| {
        client
            .select(
                m.has_link_query(g).as_str(),
                None,
                &[member.into(), role.into(), dom.into(), wildcard.into()],
            )?
            .first()
            .get_one::<bool>()
    })?;
    Ok(allowed.unwrap_or(false))
}
