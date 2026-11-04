// Command casbin-go writes expected.csv for each case directory by enforcing every combination
// of the values in fields.txt with casbin-go. An empty file named `wildcard` registers keyMatch
// as the domain matching function of g, so role links in domain '*' apply in every domain. A file
// named `context` holding `r2, p2, e2, m2` enforces with that EnforceContext.
package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/casbin/casbin/v3"
	"github.com/casbin/casbin/v3/util"
)

func main() {
	for _, dir := range os.Args[1:] {
		if err := run(dir); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", dir, err)
			os.Exit(1)
		}
	}
}

func run(dir string) error {
	e, err := casbin.NewEnforcer(filepath.Join(dir, "model.conf"), filepath.Join(dir, "policy.csv"))
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "wildcard")); err == nil {
		e.AddNamedDomainMatchingFunc("g", "keyMatch", util.KeyMatch)
		if err := e.BuildRoleLinks(); err != nil {
			return err
		}
	}
	var ctx []interface{}
	if b, err := os.ReadFile(filepath.Join(dir, "context")); err == nil {
		t := strings.Split(strings.TrimSpace(string(b)), ", ")
		ctx = append(ctx, casbin.EnforceContext{RType: t[0], PType: t[1], EType: t[2], MType: t[3]})
	}
	fields, err := readFields(filepath.Join(dir, "fields.txt"))
	if err != nil {
		return err
	}
	out, err := os.Create(filepath.Join(dir, "expected.csv"))
	if err != nil {
		return err
	}
	defer out.Close()
	for _, req := range product(fields) {
		args := append([]interface{}{}, ctx...)
		for _, v := range req {
			args = append(args, v)
		}
		ok, err := e.Enforce(args...)
		if err != nil {
			return fmt.Errorf("enforce %v: %w", req, err)
		}
		fmt.Fprintf(out, "%s, %t\n", strings.Join(req, ", "), ok)
	}
	return nil
}

func readFields(path string) ([][]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var fields [][]string
	s := bufio.NewScanner(f)
	for s.Scan() {
		var vals []string
		for _, v := range strings.Split(s.Text(), ",") {
			vals = append(vals, strings.TrimSpace(v))
		}
		fields = append(fields, vals)
	}
	return fields, s.Err()
}

func product(fields [][]string) [][]string {
	out := [][]string{{}}
	for _, vals := range fields {
		var next [][]string
		for _, prefix := range out {
			for _, v := range vals {
				next = append(next, append(append([]string{}, prefix...), v))
			}
		}
		out = next
	}
	return out
}
