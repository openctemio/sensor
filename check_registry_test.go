package main

import (
	"encoding/json"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// sensorChecks is every setup check id this sensor reports besides the
// SDK's (sdk-go sensorkit.CheckRegistry), with its codes. The platform
// copies testdata/check-registry.json and its contract test fails until
// its catalog (openctemio/openctem, server/internal/app/sensor) explains
// every id and code. Add a new check here in the same change; never rename
// an id or a code. Refresh the file with
// `go test -run TestCheckRegistryGolden -update .`.
var sensorChecks = []struct {
	ID    string   `json:"id"`
	Codes []string `json:"codes"`
}{
	{checkFileUnknownKey, []string{"unknown_key"}},
	{checkFileUnsetVar, []string{"unset_var"}},
	{checkCommandsDisabled, []string{"daemon_without_commands"}},
	{checkToolRetired, []string{"retired_name"}},
	{checkToolsDeprecated, []string{"narrowing_only"}},
	{checkASNDataset, []string{"dataset_current", "dataset_stale"}},
}

var updateRegistry = flag.Bool("update", false, "rewrite testdata/check-registry.json")

// TestCheckRegistryCoversTheSource fails when a check* id constant or a
// literal check code in config_preflight.go is not in sensorChecks.
func TestCheckRegistryCoversTheSource(t *testing.T) {
	ids, codes := map[string]bool{}, map[string]bool{}
	for _, c := range sensorChecks {
		ids[c.ID] = true
		for _, code := range c.Codes {
			codes[code] = true
		}
	}
	file, err := parser.ParseFile(token.NewFileSet(), "config_preflight.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	str := func(e ast.Expr) string {
		if b, ok := e.(*ast.BasicLit); ok && b.Kind == token.STRING {
			s, _ := strconv.Unquote(b.Value)
			return s
		}
		return ""
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ValueSpec:
			for i, name := range x.Names {
				if strings.HasPrefix(name.Name, "check") && i < len(x.Values) {
					if id := str(x.Values[i]); strings.Contains(id, ".") && !ids[id] {
						t.Errorf("check id %q (%s) is not in sensorChecks", id, name.Name)
					}
				}
			}
		case *ast.KeyValueExpr:
			if k, ok := x.Key.(*ast.Ident); ok && k.Name == "Code" {
				if code := str(x.Value); code != "" && !codes[code] {
					t.Errorf("check code %q is not in sensorChecks", code)
				}
			}
		case *ast.AssignStmt:
			for i, l := range x.Lhs {
				if sel, ok := l.(*ast.SelectorExpr); ok && sel.Sel.Name == "Code" && len(x.Lhs) == len(x.Rhs) {
					if code := str(x.Rhs[i]); code != "" && !codes[code] {
						t.Errorf("check code %q is not in sensorChecks", code)
					}
				}
			}
		}
		return true
	})
}

func TestCheckRegistryGolden(t *testing.T) {
	want, err := json.MarshalIndent(map[string]any{"checks": sensorChecks}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	const path = "testdata/check-registry.json"
	if *updateRegistry {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%s is out of date: run `go test -run TestCheckRegistryGolden -update .`", path)
	}
}
