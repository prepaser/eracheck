package frontend

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIncompleteHeaderUnknownOrderTaintsOtherHeaders(t *testing.T) {
	for _, test := range []struct {
		name, other   string
		wantAmbiguous bool
	}{
		{"unaudited", "A.ERH", true},
		{"audited", "a.ERH", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{
				"emuera.config": "Sort filenames:YES\n",
				test.other:      "#DIM USER_A=0\n",
				"z.ERH":         "; no definitions\n",
				"Z.ERH":         "#DEFINE USER_A USER_B\n",
				"main.erb":      "@MAIN\nRETURN\n",
			}
			for name, source := range files {
				if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			upper, err := os.Stat(filepath.Join(root, "Z.ERH"))
			if err != nil {
				t.Fatal(err)
			}
			lower, err := os.Stat(filepath.Join(root, "z.ERH"))
			if err != nil {
				t.Fatal(err)
			}
			if os.SameFile(upper, lower) {
				t.Skip("filesystem does not support case-distinct filenames")
			}
			result, err := Load(Request{Root: root, Engine: "emuera-em", Excludes: []string{"Z.ERH"}})
			if err != nil {
				t.Fatal(err)
			}
			for _, source := range result.Project.Sources() {
				if filepath.Base(source.Path) != test.other {
					continue
				}
				if len(source.Lines) == 0 || source.Lines[0].Ambiguous != test.wantAmbiguous {
					t.Fatalf("header lines=%#v want ambiguous=%v", source.Lines, test.wantAmbiguous)
				}
				return
			}
			t.Fatal("expected header missing")
		})
	}
}
