//! pgcasbin.enforce against casbin-go's answers in tests/casbin-go/cases.

use pgrx::prelude::*;

#[pg_schema]
mod tests {
    use super::super::*;

    /// Compares pgcasbin.enforce with casbin-go's answers in tests/casbin-go/cases/*/expected.csv
    /// (regenerate them with `go run . cases/*` in tests/casbin-go).
    #[pg_test]
    fn casbin_go_reference() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/casbin-go/cases");
        let mut dirs: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        dirs.sort();
        let mut failures = vec![];
        for dir in dirs {
            let case = dir.file_name().unwrap().to_str().unwrap().to_owned();
            let name = format!("go_{case}");
            let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap();
            let wildcard = dir.join("wildcard").exists().then_some("*");
            setup_with(&name, &read("model.conf"), &read("policy.csv"), wildcard);
            let ctx = std::fs::read_to_string(dir.join("context")).map_or(String::new(), |c| {
                let names: Vec<&str> = c.trim().split(", ").collect();
                format!(
                    ", r => '{}', p => '{}', e => '{}', m => '{}'",
                    names[0], names[1], names[2], names[3]
                )
            });
            for line in read("expected.csv").lines() {
                let mut req: Vec<&str> = line.split(", ").collect();
                let want = req.pop() == Some("true");
                if pg_enforce_in(&name, &ctx, &req) != want {
                    failures.push(format!("{case}: {line}"));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "casbin-go disagrees on:\n{}",
            failures.join("\n")
        );
    }
}
