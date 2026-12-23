//! `#[pg_casbin.*]` comment lines of a model config: extra columns of rule tables, the constraints
//! and hints of role definitions, and the query shapes hinted of request definitions.

use super::{Error, Key, PType, RoleFlags};
use crate::matcher::FieldSet;
use itertools::Itertools;
use std::collections::{BTreeMap, HashMap, HashSet};
use strum::IntoEnumIterator;

/// The flags a `#[pg_casbin.constraints]` line names.
static CONSTRAINT_FLAGS: phf::Map<&str, RoleFlags> = phf::phf_map! {
    "tree" => RoleFlags::TREE,
};

/// The flags a `#[pg_casbin.hints]` line names.
static HINT_FLAGS: phf::Map<&str, RoleFlags> = phf::phf_map! {
    "leafy" => RoleFlags::LEAFY,
    "deep" => RoleFlags::DEEP,
};

#[cfg(any(test, feature = "pg_test", feature = "pg_bench"))]
impl RoleFlags {
    /// The directive lines declaring these flags, to follow a role definition.
    pub fn directive_lines(self) -> String {
        [Directive::Constraints, Directive::Hints]
            .into_iter()
            .filter_map(|d| {
                let names = d
                    .role_flags()?
                    .flags
                    .entries()
                    .filter(|&(_, &f)| self.contains(f))
                    .map(|(name, _)| name)
                    .join(", ");
                (!names.is_empty()).then(|| format!("{d} {names}\n"))
            })
            .collect()
    }
}

/// A `#[pg_casbin.*]` comment line of a model config, about the definition it follows.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, strum::Display, strum::IntoStaticStr, strum::EnumIter,
)]
pub(crate) enum Directive {
    /// Extra columns of a rule table.
    #[strum(serialize = "#[pg_casbin.extra_columns]")]
    ExtraColumns,
    /// Constraints of a role definition.
    #[strum(serialize = "#[pg_casbin.constraints]")]
    Constraints,
    /// Hints on the shape of a role definition's links, or of the queries checking a request
    /// definition.
    #[strum(serialize = "#[pg_casbin.hints]")]
    Hints,
}

/// The role flags a directive names, with what they are called and those supported, for errors.
struct RoleFlagNames {
    flags: &'static phf::Map<&'static str, RoleFlags>,
    kind: &'static str,
    supported: &'static str,
}

impl Directive {
    /// What kind of definition it must follow.
    pub(super) const fn follows(self) -> &'static str {
        match self {
            Self::ExtraColumns => "a policy or role definition",
            Self::Constraints => "a role definition",
            Self::Hints => "a request or role definition",
        }
    }

    const fn role_flags(self) -> Option<RoleFlagNames> {
        match self {
            Self::ExtraColumns => None,
            Self::Constraints => Some(RoleFlagNames {
                flags: &CONSTRAINT_FLAGS,
                kind: "constraint",
                supported: "tree",
            }),
            Self::Hints => Some(RoleFlagNames {
                flags: &HINT_FLAGS,
                kind: "hint",
                supported: "leafy, deep",
            }),
        }
    }
}

/// A section of a model config, as its header names it.
#[derive(Clone, Copy, PartialEq, Eq, strum::EnumString)]
#[strum(serialize_all = "snake_case")]
enum Section {
    RequestDefinition,
    PolicyDefinition,
    RoleDefinition,
    PolicyEffect,
    Matchers,
}

/// The `#[pg_casbin.*]` lines of a model config, which Casbin skips as comments.
#[derive(Default)]
pub(super) struct Directives {
    /// SQL column definitions by the policy or role definition they follow.
    pub(super) extra_columns: HashMap<PType, String>,
    /// Constraints and hints by the role definition they follow.
    pub(super) role_flags: BTreeMap<Key<'g'>, RoleFlags>,
    /// The fields varying per row in each query shape hinted, by the request definition they
    /// follow.
    pub(super) request_shapes: BTreeMap<Key<'r'>, Vec<FieldSet>>,
}

/// The fields that vary in each shape of `hints`, `req(const, var), req(var, const)`, None unless
/// each has `field_count` fields.
fn parse_request_shapes(hints: &str, field_count: usize) -> Option<Vec<FieldSet>> {
    let compact: String = hints.split_whitespace().collect::<String>().to_lowercase();
    compact
        .strip_suffix(')')?
        .split("),")
        .map(|shape| {
            let varies = shape
                .strip_prefix("req(")?
                .split(',')
                .map(|field| match field {
                    "const" => Some(false),
                    "var" => Some(true),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()?;
            (varies.len() == field_count).then(|| varies.iter().positions(|&v| v).collect())
        })
        .collect()
}

/// The directives of a model config, each on the line after the definition it is about:
///
/// ```text
/// [policy_definition]
/// p = sub, obj, act
/// #[pg_casbin.extra_columns] product text not null, created_at timestamptz default now()
/// [role_definition]
/// g2 = _, _, _
/// #[pg_casbin.constraints] tree
/// #[pg_casbin.hints] leafy
/// [request_definition]
/// r = sub, obj, act
/// #[pg_casbin.hints] req(const, var, const)
/// ```
///
/// gives extra columns `{p: "product text not null, created_at timestamptz default now()"}` and
/// role flags `{g2: TREE | LEAFY}` and request shapes `{r: [{obj}]}`. `loaded` tells whether Casbin
/// loads a definition; `requests` are the fields of those it loads.
pub(super) fn parse_directives(
    conf: &str,
    requests: &[Vec<String>],
    loaded: impl Fn(PType) -> bool,
) -> Result<Directives, Error> {
    let mut directives = Directives::default();
    let mut flagged = HashSet::new();
    let (mut section, mut key) = (None, None);
    for line in conf.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            (section, key) = (name.parse::<Section>().ok(), None);
        } else if let Some((directive, value)) =
            Directive::iter().find_map(|d| Some((d, line.strip_prefix(<&str>::from(d))?)))
        {
            let misplaced = || Error::MisplacedDirective(directive, line.to_owned());
            let key: &str = key.ok_or_else(misplaced)?;
            let unloaded = || Error::DirectiveOfUnloadedDefinition(directive, key.to_owned());
            let duplicate = || Error::DuplicateDirective(directive, key.to_owned());
            match (directive.role_flags(), section) {
                (_, Some(Section::RequestDefinition)) if directive == Directive::Hints => {
                    let r: Key<'r'> = key.parse().map_err(|()| unloaded())?;
                    let fields = requests.get(r.offset()).ok_or_else(unloaded)?;
                    let shapes = parse_request_shapes(value, fields.len()).ok_or_else(|| {
                        Error::InvalidRequestHint {
                            request: key.to_owned(),
                            field_count: fields.len(),
                            hint: value.trim().to_owned(),
                        }
                    })?;
                    if directives.request_shapes.insert(r, shapes).is_some() {
                        return Err(duplicate());
                    }
                }
                (Some(names), Some(Section::RoleDefinition)) => {
                    let gtype: Key<'g'> = key.parse().map_err(|()| unloaded())?;
                    loaded(gtype.into()).ok_or_else(unloaded)?;
                    if !flagged.insert((directive, gtype)) {
                        return Err(duplicate());
                    }
                    let flags = value.split(',').map(str::trim).try_fold(
                        RoleFlags::empty(),
                        |flags, name| {
                            let flag = names.flags.get(&name.to_lowercase()).ok_or_else(|| {
                                Error::UnknownRoleFlag {
                                    kind: names.kind,
                                    supported: names.supported,
                                    role: key.to_owned(),
                                    name: name.to_owned(),
                                }
                            })?;
                            Ok::<_, Error>(flags | *flag)
                        },
                    )?;
                    *directives.role_flags.entry(gtype).or_default() |= flags;
                }
                (None, Some(s @ (Section::PolicyDefinition | Section::RoleDefinition))) => {
                    let ptype = match s {
                        Section::PolicyDefinition => key.parse().map(PType::P),
                        _ => key.parse().map(PType::G),
                    }
                    .map_err(|()| unloaded())?;
                    loaded(ptype).ok_or_else(unloaded)?;
                    if directives
                        .extra_columns
                        .insert(ptype, value.trim().to_owned())
                        .is_some()
                    {
                        return Err(duplicate());
                    }
                }
                _ => return Err(misplaced()),
            }
        } else if line.starts_with("#[pg_casbin.") {
            return Err(Error::UnknownDirective(line.to_owned()));
        } else if !line.starts_with(['#', ';'])
            && let Some((name, _)) = line.split_once('=')
        {
            key = Some(name.trim());
        }
    }
    if let Some((gtype, _)) = directives
        .role_flags
        .iter()
        .find(|(_, flags)| flags.contains(RoleFlags::DEEP) && !flags.contains(RoleFlags::TREE))
    {
        return Err(Error::DeepWithoutTree(gtype.to_string()));
    }
    Ok(directives)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{RBAC, RBAC_DOM, compile, ptype};
    use super::*;
    use casbin::Model as _;

    /// Every assertion of a parsed model as (section, key, value, tokens), sorted.
    fn assertions(conf: &str) -> Vec<(String, String, String, Vec<String>)> {
        let m = pollster::block_on(casbin::DefaultModel::from_str(conf)).unwrap();
        let mut out: Vec<_> = m
            .get_model()
            .iter()
            .flat_map(|(section, map)| {
                map.iter().map(move |(key, a)| {
                    (
                        section.clone(),
                        key.clone(),
                        a.value.clone(),
                        a.tokens.clone(),
                    )
                })
            })
            .collect();
        out.sort();
        out
    }

    #[test]
    fn reads_extra_columns_after_definitions() {
        let conf = RBAC_DOM
            .replace(
                "p = sub, dom, obj, act, eft\n",
                "p = sub, dom, obj, act, eft\n#[pg_casbin.extra_columns] product text not null\n",
            )
            .replace(
                "g2 = _, _\n",
                "g2 = _, _\n  #[pg_casbin.extra_columns]  created_at timestamptz default now()\n",
            );
        let m = compile(&conf, 10, None).unwrap();
        assert_eq!(
            m.extra_columns,
            HashMap::from([
                (
                    ptype("g2"),
                    "created_at timestamptz default now()".to_owned()
                ),
                (ptype("p"), "product text not null".to_owned())
            ])
        );
        // Casbin skips them as comments.
        assert_eq!(assertions(&conf), assertions(RBAC_DOM));
        let err = |conf: String| compile(&conf, 10, None).err().unwrap();
        assert!(
            err(RBAC.replace(
                "[policy_definition]\n",
                "[policy_definition]\n#[pg_casbin.extra_columns] x text\n"
            ))
            .contains("must follow a policy or role definition")
        );
        assert!(
            err(RBAC.replace("m = g(", "#[pg_casbin.extra_columns] x text\nm = g("))
                .contains("must follow a policy or role definition")
        );
        assert!(
            err(RBAC.replace(
                "g = _, _\n",
                "g = _, _\n#[pg_casbin.extra_columns] x text\n#[pg_casbin.extra_columns] y text\n"
            ))
            .contains("given twice for g")
        );
        assert!(
            err(RBAC.replace("g = _, _\n", "g = _, _\n#[pg_casbin.extra_column] x text\n"))
                .contains("unknown pg_casbin directive")
        );
        assert!(
            err(RBAC.replace(
                "p = sub, obj, act\n",
                "p = sub, obj, act\np3 = sub\n#[pg_casbin.extra_columns] x text\n"
            ))
            .contains("follows p3, which Casbin does not load")
        );
        // Matchers read fields only.
        let conf = RBAC.replace(
            "p = sub, obj, act\n",
            "p = sub, obj, act\n#[pg_casbin.extra_columns] x text\n",
        );
        assert!(compile(&conf.replace("r.act == p.act", "r.act == p.x"), 10, None).is_err());
    }

    #[test]
    fn reads_constraints_of_role_definitions() {
        let tree = |conf: &str| compile(conf, 10, None).map(|m| m.role_flags);
        let conf = RBAC_DOM.replace("g2 = _, _\n", "g2 = _, _\n#[pg_casbin.constraints] tree\n");
        assert_eq!(
            tree(&conf).unwrap(),
            BTreeMap::from([(Key::new(2), RoleFlags::TREE)])
        );
        // Casbin skips them as comments.
        assert_eq!(assertions(&conf), assertions(RBAC_DOM));
        let err = |conf: String| tree(&conf).err().unwrap();
        assert!(
            err(RBAC_DOM.replace(
                "p = sub, dom, obj, act, eft\n",
                "p = sub, dom, obj, act, eft\n#[pg_casbin.constraints] tree\n"
            ))
            .contains("must follow a role definition")
        );
        assert!(
            err(RBAC_DOM.replace("g2 = _, _\n", "g2 = _, _\n#[pg_casbin.constraints] dag\n"))
                .contains("unknown constraint dag of g2")
        );
        assert!(
            err(RBAC_DOM.replace(
                "g2 = _, _\n",
                "g2 = _, _\n#[pg_casbin.constraints] tree\n#[pg_casbin.constraints] tree\n"
            ))
            .contains("given twice for g2")
        );
    }

    #[test]
    fn reads_hints_of_role_definitions() {
        let conf = RBAC_DOM.replace(
            "g2 = _, _\n",
            "g2 = _, _\n#[pg_casbin.constraints] tree\n#[pg_casbin.hints] leafy\n",
        );
        let m = compile(&conf, 10, None).unwrap();
        assert_eq!(
            m.role_flags(Key::new(2)),
            RoleFlags::TREE | RoleFlags::LEAFY
        );
        assert!(m.is_tree(Key::new(2)) && !m.is_leafy(Key::new(1)));
        assert_eq!(assertions(&conf), assertions(RBAC_DOM));
        let err = |conf: String| compile(&conf, 10, None).err().unwrap();
        assert!(
            err(RBAC_DOM.replace("g2 = _, _\n", "g2 = _, _\n#[pg_casbin.hints] wide\n"))
                .contains("unknown hint wide of g2")
        );
        assert!(
            err(RBAC_DOM.replace("g2 = _, _\n", "g2 = _, _\n#[pg_casbin.hints] deep\n"))
                .contains("hint deep of g2 needs #[pg_casbin.constraints] tree")
        );
        let deep = compile(
            &conf.replace("#[pg_casbin.hints] leafy", "#[pg_casbin.hints] leafy, deep"),
            10,
            None,
        )
        .unwrap();
        assert!(deep.is_deep(Key::new(2)) && deep.is_leafy(Key::new(2)));
        assert!(
            err(RBAC_DOM.replace(
                "p = sub, dom, obj, act, eft\n",
                "p = sub, dom, obj, act, eft\n#[pg_casbin.hints] leafy\n"
            ))
            .contains("must follow a request or role definition")
        );
    }

    #[test]
    fn reads_query_shapes_of_request_definitions() {
        let hinted = |hints: &str| {
            RBAC.replace(
                "r = sub, obj, act\n",
                &format!("r = sub, obj, act\n#[pg_casbin.hints] {hints}\n"),
            )
        };
        let conf = hinted("req(const, const, var), req( VAR,const , const )");
        let m = compile(&conf, 10, None).unwrap();
        let varying = |fields: &[usize]| fields.iter().copied().collect::<FieldSet>();
        assert_eq!(
            m.request_shapes,
            BTreeMap::from([(Key::default(), vec![varying(&[2]), varying(&[0])])])
        );
        assert_eq!(assertions(&conf), assertions(RBAC));
        let err = |conf: String| compile(&conf, 10, None).err().unwrap();
        for malformed in [
            "req(const, var)",
            "req(const, const, any)",
            "leafy",
            "req(const, const, var), ",
            "req(const, const, var) req(var, const, const)",
            "",
        ] {
            assert!(
                err(hinted(malformed)).contains("hint of r must be req(..)"),
                "{malformed}"
            );
        }
        assert!(
            err(hinted(
                "req(var, const, const)\n#[pg_casbin.hints] req(const, var, const)"
            ))
            .contains("given twice for r")
        );
        assert!(
            err(RBAC.replace(
                "r = sub, obj, act\n",
                "r = sub, obj, act\nr3 = sub\n#[pg_casbin.hints] req(var)\n"
            ))
            .contains("follows r3, which Casbin does not load")
        );
    }
}
