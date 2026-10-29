//! SQL for a model's objects: table names, the statements that create and drop its rule and
//! closure partitions (with indexes, statistics and change triggers), keep its role closure and
//! subject levels current, and carry its rules across a recompile.

use crate::matcher::{self, Operand, equality};
use crate::model::{Model, RoleDefinition, rule_columns};
use crate::pg::Quote;
use rhai::Expr;

impl Model {
    /// `casbin.rule_{name}`, the model's partition of casbin.rule.
    #[inline]
    pub fn rule_table_name(&self) -> String {
        format!("casbin.rule_{}", self.name)
    }

    /// `casbin.rule_{name}__{ptype}`, the partition of `rule_table_name` for one rule type.
    #[inline]
    pub fn rule_leaf_name(&self, ptype: &str) -> String {
        format!("casbin.rule_{}__{ptype}", self.name)
    }

    /// `casbin.role_closure_{name}`, the model's partition of casbin.role_closure.
    #[inline]
    pub fn closure_table_name(&self) -> String {
        format!("casbin.role_closure_{}", self.name)
    }

    /// `casbin.role_closure_{name}__{gtype}`, the closure of one role definition.
    #[inline]
    pub fn closure_leaf_name(&self, gtype: &str) -> String {
        format!("casbin.role_closure_{}__{gtype}", self.name)
    }

    /// Creates the model's partitions, indexes, statistics and triggers.
    pub fn create_sql_iter(&self) -> impl Iterator<Item = String> {
        gen move {
            let rule = self.rule_table_name();
            let closure = self.closure_table_name();
            let m = self.name.quoted();
            yield format!(
                "create table {rule} partition of casbin.rule for values in ({m}) partition by list (ptype)"
            );
            yield format!("alter table {rule} alter column model set default {m}");
            yield format!(
                "create table {closure} partition of casbin.role_closure for values in ({m}) partition by list (gtype)"
            );
            for pt in self.ptypes() {
                yield format!(
                    "create table {} partition of {rule} for values in ({})",
                    self.rule_leaf_name(&pt),
                    pt.quoted()
                );
            }
            for (g, _) in self.role_types() {
                yield format!(
                    "create table {} partition of {closure} for values in ({})",
                    self.closure_leaf_name(&g),
                    g.quoted()
                );
            }
            let leaf = self.rule_leaf_name("p");
            // Rule columns compared with request fields: by `==`, as `p.x == r.x || p.x == "*"`, or as
            // the rule side of a role call whose other side is a request field or literal.
            let cols: Vec<String> = {
                let root = matcher::parse(&self.matcher).expect("compiled matcher parses");
                let mut cols: Vec<usize> = vec![];
                let mut add = |o: Option<Operand>| {
                    if let Some(Operand::P(i)) = o {
                        if !cols.contains(&i) {
                            cols.push(i);
                        }
                    }
                };
                let request = |o: &Option<Operand>| matches!(o, Some(Operand::R(_)));
                matcher::walk(&root, &mut |e| {
                    if let Some((l, r)) = equality(e) {
                        let (l, r) = (self.resolve(l), self.resolve(r));
                        if request(&r) {
                            add(l.clone());
                        }
                        if request(&l) {
                            add(r);
                        }
                    }
                    if let Expr::Or(xs, _) = e {
                        if let Some((col, values)) = self.any_of(xs) {
                            if values.iter().any(|v| matches!(v, Operand::R(_))) {
                                add(Some(col));
                            }
                        }
                    }
                    let role_args = match e {
                        Expr::FnCall(f, _)
                            if f.op_token.is_none() && self.role(f.name.as_str()).is_some() =>
                        {
                            Some(&f.args)
                        }
                        _ => None,
                    };
                    if let Some(args) = role_args {
                        let ops: Vec<Option<Operand>> =
                            args.iter().take(2).map(|a| self.resolve(a)).collect();
                        let fixed = |o: &Option<Operand>| {
                            matches!(o, Some(Operand::R(_) | Operand::Lit(_)))
                        };
                        if fixed(&ops[0]) {
                            add(ops[1].clone());
                        }
                        if fixed(&ops[1]) {
                            add(ops[0].clone());
                        }
                    }
                });
                cols.iter().map(|i| format!("v{i}")).collect()
            };
            // One index led by each bound column: whichever request field varies per row of the
            // enclosing query, the others narrow the rules, and either side of the join can drive.
            for i in 0..cols.len() {
                let rest = cols
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| *j != i)
                    .map(|(_, c)| c.as_str());
                let keys: Vec<&str> = std::iter::once(cols[i].as_str()).chain(rest).collect();
                yield format!("create index on {leaf} ({})", keys.join(", "));
            }
            if cols.len() > 1 {
                yield format!("create statistics on {} from {leaf}", cols.join(", "));
            }
            // Indexes inherited from casbin.role_closure lead with its constant model/gtype columns.
            for (g, _) in self.role_types() {
                let closure = self.closure_leaf_name(&g);
                yield format!("create index on {closure} (member, dom, role)");
                yield format!("create index on {closure} (role, dom, member)");
                yield format!("create statistics on dom, member, role from {closure}");
            }
            for t in std::iter::once(rule)
                .chain(self.ptypes().into_iter().map(|pt| self.rule_leaf_name(&pt)))
            {
                yield format!(
                    "create trigger rule_changed after insert or update or delete on {t} \
                     for each statement execute function casbin.rule_changed({m})"
                );
                yield format!(
                    "create trigger rule_truncated after truncate on {t} \
                     for each statement execute function casbin.rule_changed({m})"
                );
            }
        }
    }

    /// Statements that recompute the closure of role definition `g` up to the hierarchy limit.
    /// With a wildcard domain W, a path may mix W-links with links of one concrete domain.
    pub fn closure_rebuild_sql_iter(&self, g: &str) -> impl Iterator<Item = String> {
        gen move {
            let leaf = self.closure_leaf_name(g);
            let dom = if self.role(g).is_some_and(RoleDefinition::has_domain) {
                "v2"
            } else {
                "''"
            };
            let (link, next_dom) = match self.wildcard(g) {
                Some(w) => {
                    let w = w.quoted();
                    (
                        format!("(e.dom = c.dom or e.dom = {w} or c.dom = {w})"),
                        format!("case when c.dom = {w} then e.dom else c.dom end"),
                    )
                }
                None => ("e.dom = c.dom".to_owned(), "c.dom".to_owned()),
            };
            yield format!("delete from {leaf}");
            yield format!(
                "insert into {leaf} (model, gtype, dom, member, role, depth) \
                     with recursive e as ( \
                       select distinct v0 as member, v1 as role, {dom} as dom from {rules} where v0 <> v1 \
                     ), c(member, role, dom, depth) as ( \
                       select member, role, dom, 1 from e \
                       union \
                       select c.member, e.role, {next_dom}, c.depth + 1 from c \
                       join e on e.member = c.role and {link} \
                       where c.depth < {max} \
                     ) \
                     select {m}, {gq}, dom, member, role, min(depth) from c \
                     where member <> role group by dom, member, role",
                rules = self.rule_leaf_name(g),
                max = self.max_hierarchy_level,
                m = self.name.quoted(),
                gq = g.quoted(),
            );
        }
    }

    /// Statements that recompute casbin.subject_level the way casbin-go orders subjects: BFS levels
    /// from the roots of g per literal domain; with several paths the deepest wins; members never
    /// reached from a root (cycles) get level 1.
    pub fn subject_levels_sql_iter(&self) -> impl Iterator<Item = String> {
        gen move {
            let m = self.name.quoted();
            let dom = if self.role("g").is_some_and(RoleDefinition::has_domain) {
                "v2"
            } else {
                "''"
            };
            yield format!("delete from casbin.subject_level where model = {m}");
            yield format!(
                "insert into casbin.subject_level (model, dom, name, level) \
                     with recursive e as ( \
                       select distinct v0 as child, v1 as parent, {dom} as dom from {rules} \
                     ), nodes as ( \
                       select dom, child as name from e union select dom, parent from e \
                     ), walk(dom, name, level) as ( \
                       select n.dom, n.name, 0 from nodes n \
                       where not exists (select 1 from e where e.dom = n.dom and e.child = n.name) \
                       union \
                       select w.dom, e.child, w.level + 1 from walk w \
                       join e on e.dom = w.dom and e.parent = w.name where w.level < 64 \
                     ) \
                     select {m}, n.dom, n.name, \
                       coalesce((select max(w.level) from walk w where w.dom = n.dom and w.name = n.name), 1) \
                     from nodes n",
                rules = self.rule_leaf_name("g"),
            );
        }
    }

    /// Drops a model's partitions and subject levels. Takes only the name: a model compiled by an
    /// older pg_casbin cannot be loaded, yet must stay droppable.
    pub fn drop_sql_iter(name: &str) -> impl Iterator<Item = String> {
        gen move {
            yield format!(
                "delete from casbin.subject_level where model = {}",
                name.quoted()
            );
            yield format!("drop table if exists casbin.rule_{name}");
            yield format!("drop table if exists casbin.role_closure_{name}");
        }
    }

    /// Saves a model's rules in a temp table across `drop_sql_iter` and `create_sql_iter`; see
    /// `restore_rules_sql_iter`. Takes only the name, like `drop_sql_iter`.
    pub fn save_rules_sql(name: &str) -> String {
        format!(
            "create temp table pg_casbin_saved on commit drop as \
             select id, ptype, {} from casbin.rule where model = {}",
            rule_columns(", ", |i| format!("v{i}")),
            name.quoted()
        )
    }

    /// Moves the rules saved by `save_rules_sql` into this model's partitions.
    pub fn restore_rules_sql_iter(&self) -> impl Iterator<Item = String> {
        gen move {
            yield format!(
                "insert into {} (id, ptype, {cols}) select id, ptype, {cols} from pg_temp.pg_casbin_saved",
                self.rule_table_name(),
                cols = rule_columns(", ", |i| format!("v{i}"))
            );
            yield "drop table pg_temp.pg_casbin_saved".to_owned();
        }
    }

    /// Whether member $1 reaches role $2 through role definition `gtype` in domain $3 or $4.
    pub fn has_link_sql(&self, gtype: &str) -> String {
        format!(
            "select exists (select 1 from {} where member = $1 and role = $2 and dom in ($3, $4))",
            self.closure_leaf_name(gtype)
        )
    }
}
