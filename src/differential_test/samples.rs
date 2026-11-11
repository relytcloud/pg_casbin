//! Real casbin_rule dumps replayed against casbin-rs.

use pgrx::prelude::*;

#[pg_schema]
mod tests {
    use super::super::*;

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
        let column = |i: usize| rows.iter().map(|r| r[i].as_str()).collect_vec();
        let ids = rows
            .iter()
            .map(|r| r[0].parse::<i64>().unwrap())
            .collect_vec();
        Spi::run_with_args(
            &format!(
                "create temp table {name}_dump as select * from unnest($1, $2, $3, $4, $5, $6, $7, $8) \
                 u(id, ptype, v0, v1, v2, v3, v4, v5)"
            ),
            &[
                ids.into(),
                column(1).into(),
                column(2).into(),
                column(3).into(),
                column(4).into(),
                column(5).into(),
                column(6).into(),
                column(7).into(),
            ],
        )
        .unwrap();
        let model = crate::model::Model::cached(name).unwrap().unwrap();
        model.ptypes().for_each(|ptype| {
            let columns = model.field_columns(ptype);
            let values = (0..columns.len()).map(|i| format!("v{i}")).join(", ");
            Spi::run(&format!(
                "insert into pgcasbin.rule_{name}__{ptype} (id, {columns}) select id, {values} \
                 from {name}_dump where ptype = '{ptype}'",
                columns = columns.join(", ")
            ))
            .unwrap();
        });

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
                let fields = &r[1..];
                let len = fields
                    .iter()
                    .rposition(|v| !v.is_empty())
                    .map_or(0, |i| i + 1);
                fields[..len].join(", ")
            })
            .collect();
        let e = casbin(conf, &policy.join("\n"), true);
        let allowed = |request: &[&str]| e.enforce(request.to_vec()).unwrap();

        let of = |ptype: &'static str| rows.iter().filter(move |r| r[1] == ptype);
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
                let request = [
                    *user,
                    *tenant,
                    rng.pick(&concrete).as_str(),
                    *rng.pick(&acts),
                ];
                let want = allowed(&request);
                assert_eq!(
                    pg_enforce(name, &request),
                    want,
                    "{name}: enforce {request:?}"
                );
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
