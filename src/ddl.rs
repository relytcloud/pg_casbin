//! Objects and maintenance statements for a model's partitions: rule and closure leaves, their
//! indexes and statistics, the change triggers, and the role closure and subject levels.

use crate::matcher::{self, any_of, equality, operand, Operand};
use crate::model::{closure_leaf, closure_table, rule_leaf, rule_table, Model, RoleDefinition, MODEL_NAME};
use crate::pg::quote;
use rhai::Expr;

impl Model {
    /// DDL that creates the model's partitions, indexes, statistics and triggers.
    pub fn ddl(&self) -> Vec<String> {
        let rule = rule_table(MODEL_NAME);
        let closure = closure_table(MODEL_NAME);
        let m = quote(MODEL_NAME);
        let mut out = vec![
            format!("create table {rule} partition of casbin.rule for values in ({m}) partition by list (ptype)"),
            format!("alter table {rule} alter column model set default {m}"),
            format!("create table {closure} partition of casbin.role_closure for values in ({m}) partition by list (gtype)"),
        ];
        let mut triggered = vec![rule.clone()];
        for pt in self.ptypes() {
            let leaf = rule_leaf(MODEL_NAME, &pt);
            out.push(format!("create table {leaf} partition of {rule} for values in ({})", quote(&pt)));
            triggered.push(leaf);
        }
        for (g, _) in self.role_types() {
            out.push(format!(
                "create table {} partition of {closure} for values in ({})",
                closure_leaf(MODEL_NAME, &g),
                quote(&g)
            ));
        }
        let leaf = rule_leaf(MODEL_NAME, "p");
        // Rule columns compared with request fields: by `==`, as `p.x == r.x || p.x == "*"`, or as
        // the rule side of a role call whose other side is a request field or literal.
        let cols: Vec<String> = {
            let ast = matcher::parse(&self.matcher).expect("compiled matcher parses");
            let mut cols: Vec<usize> = vec![];
            let mut add = |o: Option<Operand>| {
                if let Some(Operand::P(i)) = o {
                    if !cols.contains(&i) {
                        cols.push(i);
                    }
                }
            };
            let request = |o: &Option<Operand>| matches!(o, Some(Operand::R(_)));
            matcher::walk(matcher::root(&ast), &mut |e| {
                if let Some((l, r)) = equality(e) {
                    let (l, r) = (operand(l, self), operand(r, self));
                    if request(&r) {
                        add(l.clone());
                    }
                    if request(&l) {
                        add(r);
                    }
                }
                if let Expr::Or(xs, _) = e {
                    if let Some((col, values)) = any_of(xs, self) {
                        if values.iter().any(|v| matches!(v, Operand::R(_))) {
                            add(Some(col));
                        }
                    }
                }
                let role_args = match e {
                    Expr::FnCall(f, _) if f.op_token.is_none() && self.role(f.name.as_str()).is_some() => Some(&f.args),
                    _ => None,
                };
                if let Some(args) = role_args {
                    let ops: Vec<Option<Operand>> = args.iter().take(2).map(|a| operand(a, self)).collect();
                    let fixed = |o: &Option<Operand>| matches!(o, Some(Operand::R(_) | Operand::Lit(_)));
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
        for (i, lead) in cols.iter().enumerate() {
            let rest = cols.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, c)| c.as_str());
            let keys: Vec<&str> = std::iter::once(lead.as_str()).chain(rest).collect();
            out.push(format!("create index on {leaf} ({})", keys.join(", ")));
        }
        if cols.len() > 1 {
            out.push(format!("create statistics on {} from {leaf}", cols.join(", ")));
        }
        // Indexes inherited from casbin.role_closure lead with its constant model/gtype columns.
        for (g, _) in self.role_types() {
            let closure = closure_leaf(MODEL_NAME, &g);
            out.push(format!("create index on {closure} (member, dom, role)"));
            out.push(format!("create index on {closure} (role, dom, member)"));
            out.push(format!("create statistics on dom, member, role from {closure}"));
        }
        for t in triggered {
            out.push(format!(
                "create trigger rule_changed after insert or update or delete on {t} \
                 for each statement execute function casbin.rule_changed({m})"
            ));
            out.push(format!(
                "create trigger rule_truncated after truncate on {t} \
                 for each statement execute function casbin.rule_changed({m})"
            ));
        }
        out
    }

    /// Statements that recompute the closure of role definition `g` up to the hierarchy limit.
    /// With a wildcard domain W, a path may mix W-links with links of one concrete domain.
    pub fn closure_rebuild(&self, g: &str) -> [String; 2] {
        let leaf = closure_leaf(MODEL_NAME, g);
        let dom = if self.role(g).is_some_and(RoleDefinition::has_domain) { "v2" } else { "''" };
        let (link, next_dom) = match self.wildcard(g) {
            Some(w) => {
                let w = quote(w);
                (
                    format!("(e.dom = c.dom or e.dom = {w} or c.dom = {w})"),
                    format!("case when c.dom = {w} then e.dom else c.dom end"),
                )
            }
            None => ("e.dom = c.dom".to_owned(), "c.dom".to_owned()),
        };
        [
            format!("delete from {leaf}"),
            format!(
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
                rules = rule_leaf(MODEL_NAME, g),
                max = self.max_hierarchy_level,
                m = quote(MODEL_NAME),
                gq = quote(g),
            ),
        ]
    }

    /// Statements that recompute casbin.subject_level the way casbin-go orders subjects: BFS levels
    /// from the roots of g per literal domain; with several paths the deepest wins; members never
    /// reached from a root (cycles) get level 1.
    pub fn subject_levels(&self) -> [String; 2] {
        let m = quote(MODEL_NAME);
        let dom = if self.role("g").is_some_and(RoleDefinition::has_domain) { "v2" } else { "''" };
        [
            format!("delete from casbin.subject_level where model = {m}"),
            format!(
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
                rules = rule_leaf(MODEL_NAME, "g"),
            ),
        ]
    }
}
