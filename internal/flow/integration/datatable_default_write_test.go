package integration

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestDataTableDefaultWritesAndFirstFailure(t *testing.T) {
	for _, test := range []struct {
		name, initial, setup, command string
		code                          string
		site                          string
	}{
		{"direct", "1", "", `DT_COLUMN_OPTIONS "d","id",DEFAULT,--USER_N,DEFAULT,10`, "ERA146", "next"},
		{"composed", "1", "", `DT_COLUMN_OPTIONS "d","id",DEFAULT,(--USER_N)+SQRT(USER_N),DEFAULT,10`, "ERA146", "next"},
		{"multiple", "2", "", `DT_COLUMN_OPTIONS "d","id",DEFAULT,--USER_N,DEFAULT,--USER_N`, "ERA146", "next"},
		{"custom numeric column", "1", `DT_COLUMN_ADD "d","n",3` + "\n", `DT_COLUMN_OPTIONS "d","n",DEFAULT,--USER_N`, "ERA146", "next"},
		{"tracked names", "1", "USER_TABLE '= \"d\"\nUSER_COLUMN '= \"id\"\n", `DT_COLUMN_OPTIONS USER_TABLE,USER_COLUMN,DEFAULT,--USER_N`, "ERA146", "next"},
		{"safe", "2", "", `DT_COLUMN_OPTIONS "d","id",DEFAULT,--USER_N`, "ERA146", "tail"},
		{"missing column", "1", "", `DT_COLUMN_OPTIONS "d","missing",DEFAULT,--USER_N`, "ERA178", "command"},
		{"wrong type", "1", "", `DT_COLUMN_OPTIONS "d","id",DEFAULT,"bad",DEFAULT,--USER_N`, "ERA178", "command"},
		{"previous division", "1", "", `DT_COLUMN_OPTIONS "d","id",DEFAULT,1/0,DEFAULT,--USER_N`, "ERA146", "command"},
		{"short circuit", "1", "", `DT_COLUMN_OPTIONS "d","id",DEFAULT,0&&(--USER_N)`, "ERA146", "tail"},
	} {
		for _, reduction := range []string{"NO", "YES"} {
			t.Run(fmt.Sprintf("%s/%s", test.name, reduction), func(t *testing.T) {
				root := t.TempDir()
				prefix := "@MAIN\n#DIM USER_N\n#DIM USER_Z\n#DIMS USER_TABLE\n#DIMS USER_COLUMN\nSKIPDISP 0\nUSER_N=" + test.initial + "\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\n" + test.setup
				commandLine := strings.Count(prefix, "\n") + 1
				source := prefix + test.command + "\nPRINTV 1/USER_N\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+reduction+"\n"), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				line := commandLine
				switch test.site {
				case "next":
					line++
				case "tail":
					line += 3
				}
				var got []string
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA146" || diagnostic.Code == "ERA178" {
						got = append(got, fmt.Sprintf("%s:%d", diagnostic.Code, diagnostic.Line))
					}
				}
				want := []string{fmt.Sprintf("%s:%d", test.code, line)}
				if !slices.Equal(got, want) {
					t.Fatalf("diagnostics = %v, want %v: %+v", got, want, result.Diagnostics)
				}
			})
		}
	}
}
