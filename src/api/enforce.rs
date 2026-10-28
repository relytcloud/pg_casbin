//! Enforcement; callers need no privileges on the rule tables.

use crate::catalog::{self, privileged};
use pgrx::prelude::*;

/// Casbin's enforce(): `request` follows request_definition order; a NULL field yields false.
/// With a constant model, the planner hook inlines the model's decision expression instead
/// (templates.expr in rbac.model), so the planner can join it with the rest of the query.
///   where rbac.enforce(array[$sub, ds.id, 'read'])
///   where rbac.enforce(array[$sub, $dom, ds.id, 'read'], 'docs')
#[pg_extern(stable, parallel_safe, cost = 1000)]
fn enforce(request: Option<Array<&str>>, model: default!(Option<&str>, "'default'")) -> bool {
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

/// Casbin's built-in matching functions, evaluated by casbin-rs; compiled matchers call it for
/// built-ins without a native SQL form.
#[pg_extern(immutable, parallel_safe)]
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
