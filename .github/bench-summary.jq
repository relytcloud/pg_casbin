# The summary of a bench run (the input) against the last one ($last[0], or null): benches slower
# or faster by more than 10% first, as {markdown, slower, faster}.

def duration:
  def three_digits:
    if . >= 100 then round elif . >= 10 then (. * 10 | round) / 10 else (. * 100 | round) / 100 end;
  if . >= 1e9 then "\(. / 1e9 | three_digits) s"
  elif . >= 1e6 then "\(. / 1e6 | three_digits) ms"
  elif . >= 1e3 then "\(. / 1e3 | three_digits) us"
  else "\(three_digits) ns" end;

def percent: (if . > 0 then "+" else "" end) + "\(. * 10 | round / 10)%";

def table($header; rows):
  "| \($header | join(" | ")) |",
  "|\($header | map(" --- ") | join("|"))|",
  (rows | "| \(join(" | ")) |");

def comparison_table:
  if . == [] then "None." else
    table(["bench", "last run", "this run", "change"];
          .[] | ["`\(.name)`", (.last_ns | duration), (.ns | duration), "**\(.change | percent)**"])
  end;

def short: .[0:7];

10 as $threshold
| . as $run
| $last[0] as $last_run
| (($last_run.benches // []) | map(select(.status == "ok") | {key: .name, value: .ns}) | from_entries) as $last_ns
| [$run.benches[] | select(.status == "ok") | . + {last_ns: $last_ns[.name]}
   | . + {change: (if .last_ns then (.ns - .last_ns) / .last_ns * 100 else null end)}] as $benches
| ($benches | map(select(.change != null))) as $compared
| ($compared | map(select(.change > $threshold)) | sort_by(-.change)) as $slower
| ($compared | map(select(.change < -$threshold)) | sort_by(.change)) as $faster
| ($benches | map(select(.change == null))) as $new
| ($run.benches | map(select(.status != "ok"))) as $not_ok
| ($not_ok | map(select(.name | contains("bm25") | not))) as $failed
| ($not_ok | map(select(.name | contains("bm25")))) as $without_pg_search
| ($last_ns | keys - ($run.benches | map(.name))) as $removed
| ($benches | map({key: .name, value: .ns}) | from_entries) as $ns
| [$casbin_go | split("\n")[]
   | capture("^BenchmarkEnforce/(?<cell>\\S+)-\\d+\\s+\\d+\\s+(?<ns>[0-9.]+) ns/op")
   | {cell, casbin_go: (.ns | tonumber), pg_casbin: $ns["pg_enforce_\(.cell)"]}
   | select(.pg_casbin)] as $enforce
| {
    slower: $slower | map(.name),
    faster: $faster | map(.name),
    markdown: ([
      "## Benches at `\($run.sha | short)`",
      "",
      if $last_run then
        "Against the last run at `\($last_run.sha | short)` "
        + "([changes](https://github.com/\(env.GITHUB_REPOSITORY)/compare/\($last_run.sha)...\($run.sha))): "
        + "**\($slower | length) slower**, **\($faster | length) faster**, "
        + "\(($compared | length) - ($slower | length) - ($faster | length)) within \($threshold)%.",
        if $last_run.cpu != $run.cpu then
          "",
          "**The two runs used different CPUs**, `\($last_run.cpu)` then `\($run.cpu)`, so changes may come from the machine."
        else empty end,
        "",
        "### Slower by more than \($threshold)%",
        "",
        ($slower | comparison_table),
        "",
        "### Faster by more than \($threshold)%",
        "",
        ($faster | comparison_table)
      else
        "No last run to compare with."
      end,
      if $failed != [] then
        "", "### Failed", "", table(["bench", "error"]; $failed[] | ["`\(.name)`", (.error // "" | gsub("[\n|]"; " "))])
      else empty end,
      if $without_pg_search != [] then
        "", "Not run without pg_search: \($without_pg_search | map("`\(.name)`") | join(", "))"
      else empty end,
      if $last_run and $new != [] then "", "New: \($new | map("`\(.name)`") | join(", "))" else empty end,
      if $removed != [] then "", "Removed: \($removed | map("`\(.)`") | join(", "))" else empty end,
      "",
      "### Enforce against casbin-go",
      "",
      table(["rules and roles", "pg_casbin", "casbin-go", "casbin-go / pg_casbin"];
            $enforce[] | [.cell, (.pg_casbin | duration), (.casbin_go | duration),
                          "\(.casbin_go / .pg_casbin | if . >= 10 then round else (. * 10 | round) / 10 end)x"]),
      "",
      "<details><summary>All benches on <code>\($run.cpu)</code></summary>",
      "",
      table(["bench", "last run", "this run", "change"];
            $benches[] | ["`\(.name)`", (.last_ns // empty | duration) // "", (.ns | duration),
                          (.change // empty | percent) // ""]),
      "",
      "</details>"
    ] | join("\n"))
  }
