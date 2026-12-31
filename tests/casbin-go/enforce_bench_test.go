// Enforce with casbin-go on the model, rules and requests of the `pg_enforce` cells in
// src/bench/rbac.rs, to set beside `cargo pgrx bench pg17 pg_enforce`:
//
//	go test -bench Enforce
package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/casbin/casbin/v3"
	"github.com/casbin/casbin/v3/model"
	stringadapter "github.com/casbin/casbin/v3/persist/string-adapter"
)

const users = 10_000

const rbacModel = `
[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[role_definition]
g = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.obj == p.obj && r.act == p.act && g(r.sub, p.sub)
`

type splitMix64 uint64

func (s *splitMix64) below(n uint64) uint64 {
	*s += 0x9E3779B97F4A7C15
	z := uint64(*s)
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
	z = (z ^ (z >> 27)) * 0x94D049BB133111EB
	return (z ^ (z >> 31)) % n
}

func requests(rules, roles uint64) [][3]string {
	rng := splitMix64(42)
	out := make([][3]string, 4096)
	for i := range out {
		u := rng.below(users)
		var o uint64
		if rng.below(2) == 0 {
			o = u%roles + roles*rng.below(rules/roles)
		} else {
			o = rng.below(rules)
		}
		out[i] = [3]string{fmt.Sprintf("u%d", u), fmt.Sprintf("o%d", o), "read"}
	}
	return out
}

func policy(rules, roles uint64) string {
	var b strings.Builder
	for i := range rules {
		fmt.Fprintf(&b, "p, r%d, o%d, read\n", i%roles, i)
	}
	for r := uint64(1); r < roles; r++ {
		fmt.Fprintf(&b, "g, r%d, r%d\n", r, (r-1)/4)
	}
	for u := range uint64(users) {
		fmt.Fprintf(&b, "g, u%d, r%d\n", u, u%roles)
	}
	return b.String()
}

func BenchmarkEnforce(b *testing.B) {
	for _, cell := range []struct {
		name         string
		rules, roles uint64
	}{
		{"100_rules_1_roles", 100, 1},
		{"100_rules_10_roles", 100, 10},
		{"100_rules_100_roles", 100, 100},
		{"1k_rules_1_roles", 1_000, 1},
		{"1k_rules_10_roles", 1_000, 10},
		{"1k_rules_100_roles", 1_000, 100},
		{"1k_rules_1k_roles", 1_000, 1_000},
		{"10k_rules_1_roles", 10_000, 1},
		{"10k_rules_10_roles", 10_000, 10},
		{"10k_rules_100_roles", 10_000, 100},
		{"10k_rules_1k_roles", 10_000, 1_000},
		{"10k_rules_10k_roles", 10_000, 10_000},
	} {
		b.Run(cell.name, func(b *testing.B) {
			m, err := model.NewModelFromString(rbacModel)
			if err != nil {
				b.Fatal(err)
			}
			e, err := casbin.NewEnforcer(m, stringadapter.NewAdapter(policy(cell.rules, cell.roles)))
			if err != nil {
				b.Fatal(err)
			}
			if err := e.SetPolicyIndexByToken("p", "r_obj", "p_obj"); err != nil {
				b.Fatal(err)
			}
			requestList := requests(cell.rules, cell.roles)
			b.ResetTimer()
			for i := range b.N {
				r := requestList[(i+1)%len(requestList)]
				if _, err := e.Enforce(r[0], r[1], r[2]); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
