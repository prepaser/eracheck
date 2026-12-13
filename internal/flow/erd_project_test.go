package flow

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestERDProductionProofReplaysExistingDiagnostics(t *testing.T) {
	for _, test := range []struct {
		name    string
		engine  string
		query   string
		withERD bool
		want    []string
	}{
		{name: "emuera-em", engine: "emuera-em", withERD: true, want: []string{"ERA146", "ERA200"}},
		{name: "emuera-em-literal-variable", engine: "emuera-em", query: `GETNUMB("VALUES", "Zero")`, withERD: true, want: []string{"ERA146", "ERA200"}},
		{name: "emuera-em-padded-variable", engine: "emuera-em", query: `GETNUMB(" VALUES ", "Zero")`, withERD: true, want: []string{}},
		{name: "common", want: []string{}},
		{name: "emuera-1824", engine: "emuera-1824", withERD: true, want: []string{}},
		{name: "emuera-em-missing-table", engine: "emuera-em", want: []string{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "ERB"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("\ufeffERD機能を利用する:YES\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "ERB", "global.ERH"), []byte("#DIM VALUES, 2\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if test.withERD {
				if err := os.WriteFile(filepath.Join(root, "ERB", "VALUES.ERD"), []byte("0,Zero\n1,One\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			query := test.query
			if query == "" {
				query = `GETNUM(VALUES, "Zero")`
			}
			source := fmt.Sprintf("@MAIN\n#DIM USER_N\nUSER_N = 1 / %s\nRETURN\n@USER_CONDITION\nIF %s == 0\nRETURN\nENDIF\nPRINTL dead\n", query, query)
			if err := os.WriteFile(filepath.Join(root, "ERB", "main.ERB"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			project, err := analyzeProject(root, Options{Engine: test.engine, AnalysisLevel: "full", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, diagnostic := range project.result.Diagnostics {
				if diagnostic.Code == "ERA146" || diagnostic.Code == "ERA200" {
					got = append(got, diagnostic.Code)
					if diagnostic.Proof == nil {
						t.Fatalf("%s has no independently replayed proof: %#v", diagnostic.Code, diagnostic)
					}
				}
			}
			if !slices.Equal(got, test.want) {
				t.Fatalf("diagnostics = %v, want %v; all = %#v", got, test.want, project.result.Diagnostics)
			}
		})
	}
}
