package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestUserTableBuiltinBasenamesAndDuplicateSources(t *testing.T) {
	for _, test := range []struct {
		name, variable, csv, erd, mode string
		want                           int
	}{
		{"builtin basename", "GAMEBASE", "0,DUP\n1,DUP\n", "", "", 1},
		{"builtin unique", "GAMEBASE", "0,ONE\n1,TWO\n", "", "", 0},
		{"builtin excluded", "GAMEBASE", "0,DUP\n1,DUP\n", "", "excluded", 0},
		{"builtin disabled", "GAMEBASE", "0,DUP\n1,DUP\n", "", "disabled", 0},
		{"single source", "USER_TEST", "0,DUP\n1,DUP\n", "", "", 1},
		{"cross source", "USER_TEST", "1,DUP\n", "0,DUP\n", "", 1},
		{"unique", "USER_TEST", "0,ONE\n1,TWO\n", "", "", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{
				"emuera.config":                 "Use ERD:YES\n",
				"ERB/globals.erh":               "#DIM " + test.variable + ",2\n",
				"ERB/main.erb":                  "@MAIN\nRETURN\n",
				"CSV/" + test.variable + ".csv": test.csv,
			}
			var excludes []string
			if test.mode == "excluded" {
				excludes = []string{"CSV/" + test.variable + ".csv"}
			}
			if test.mode == "disabled" {
				files["emuera.config"] = "Use ERD:NO\n"
			}
			if test.erd != "" {
				files["ERB/"+test.variable+".erd"] = test.erd
			}
			for name, content := range files {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em", Excludes: excludes})
			if err != nil {
				t.Fatal(err)
			}
			result := semantic.Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
			count := 0
			for _, candidate := range append(loaded.Candidates, result.Candidates...) {
				if candidate.Code == "ERA160" {
					count++
				}
			}
			if count != test.want {
				t.Fatalf("ERA160 count = %d, want %d: frontend=%#v semantic=%#v", count, test.want, loaded.Candidates, result.Candidates)
			}
		})
	}
}
