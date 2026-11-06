//! Real casbin_rule dumps replayed against casbin-rs.

use pgrx::prelude::*;

#[pg_schema]
mod tests {
    use super::super::*;

    struct Rng(u64);

    impl Rng {
        fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            &xs[(self.0 % xs.len() as u64) as usize]
        }
    }

    /// Replays real casbin_rule dumps (`<name>-casbin_model.conf` + `<name>-casbin_rule.csv`
    /// in the crate root, not committed) against casbin-rs; skipped when none are present.
    #[pg_test]
    fn production_samples() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| {
                e.ok()?
                    .file_name()
                    .to_str()?
                    .strip_suffix("-casbin_model.conf")
                    .map(str::to_owned)
            })
            .filter(|n| dir.join(format!("{n}-casbin_rule.csv")).exists())
            .collect();
        names.sort();
        for (i, n) in names.iter().enumerate() {
            let conf = std::fs::read_to_string(dir.join(format!("{n}-casbin_model.conf"))).unwrap();
            let dump = std::fs::read_to_string(dir.join(format!("{n}-casbin_rule.csv"))).unwrap();
            replay_sample(&format!("sample{i}"), &conf, &dump);
        }
    }

    fn replay_sample(name: &str, conf: &str, dump: &str) {
        let rows: Vec<Vec<String>> = dump.lines().skip(1).filter_map(parse_csv_line).collect();
        Spi::run(&format!(
            "select pgcasbin.create_model($c${conf}$c$, '{name}', role_domain_wildcard => '*')"
        ))
        .unwrap();
        let col = |i: usize| -> Vec<String> { rows.iter().map(|r| r[i].clone()).collect() };
        let ids: Vec<i64> = rows.iter().map(|r| r[0].parse().unwrap()).collect();
        let model = crate::model::Model::new_from_cached(name).unwrap().unwrap();
        for ptype in model.ptypes() {
            let columns = model.field_columns(ptype);
            let values = (0..columns.len()).map(|i| format!("v{i}")).join(", ");
            Spi::run_with_args(
                &format!(
                    "insert into pgcasbin.rule_{name}__{ptype} (id, {}) select id, {values} \
                     from unnest($1, $2, $3, $4, $5, $6, $7, $8) u(id, ptype, v0, v1, v2, v3, v4, v5) \
                     where ptype = $9",
                    columns.join(", ")
                ),
                &[
                    ids.clone().into(),
                    col(1).into(),
                    col(2).into(),
                    col(3).into(),
                    col(4).into(),
                    col(5).into(),
                    col(6).into(),
                    col(7).into(),
                    ptype.to_string().into(),
                ],
            )
            .unwrap();
        }

        // casbin-rs evaluates the priority effect in load order, so load p rules sorted by priority.
        let mut ordered: Vec<&Vec<String>> = rows.iter().collect();
        ordered.sort_by_key(|r| {
            (
                r[1] != "p",
                r[7].parse::<i64>().unwrap_or(i64::MAX),
                r[0].parse::<i64>().unwrap(),
            )
        });
        let policy: Vec<String> = ordered
            .iter()
            .map(|r| {
                let mut f: Vec<&str> = r[1..].iter().map(String::as_str).collect();
                while f.last() == Some(&"") {
                    f.pop();
                }
                f.join(", ")
            })
            .collect();
        let e = casbin(conf, &policy.join("\n"), true);
        let allowed = |req: &[&str]| {
            e.enforce(req.iter().map(ToString::to_string).collect::<Vec<_>>())
                .unwrap()
        };

        let of = |pt: &'static str| rows.iter().filter(move |r| r[1] == pt);
        let user_tenants: Vec<(&str, &str)> = of("g")
            .filter(|r| r[2].starts_with("user::") && r[4] != "*")
            .map(|r| (r[2].as_str(), r[4].as_str()))
            .collect();
        let tenants: Vec<&str> = user_tenants.iter().map(|t| t.1).collect();
        let concrete: Vec<String> = of("p").map(|r| r[4].replace('*', "zz-test")).collect();
        let acts: Vec<&str> = of("p")
            .map(|r| r[5].as_str())
            .filter(|a| *a != "*")
            .chain(["nope"])
            .collect();
        let mut rng = Rng(0x9e3779b97f4a7c15);
        let (mut checked, mut granted) = (0, 0);
        for (user, tenant) in user_tenants.iter().step_by(2) {
            for j in 0..15 {
                let tenant = if j % 10 == 9 {
                    rng.pick(&tenants)
                } else {
                    tenant
                };
                let req = [
                    *user,
                    *tenant,
                    rng.pick(&concrete).as_str(),
                    *rng.pick(&acts),
                ];
                let want = allowed(&req);
                assert_eq!(pg_enforce(name, &req), want, "{name}: enforce {req:?}");
                checked += 1;
                granted += want as usize;
            }
        }
        assert!(
            granted > 0 && granted < checked,
            "{name}: {granted}/{checked} granted"
        );
    }
}
