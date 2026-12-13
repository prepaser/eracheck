package integration

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestArrayCommandTrackedBoundaries(t *testing.T) {
	tests := []struct {
		name, declarations, assignments, command string
		want                                     string
	}{
		{"remove tracked start", "#DIM USER_A,3", "USER_N=99", "ARRAYREMOVE USER_A,USER_N,1", "outside its target"},
		{"remove negative", "#DIM USER_A,3", "USER_N=-1", "ARRAYREMOVE USER_A,USER_N,1", "cannot be negative"},
		{"remove system negative", "", "USER_N=-1", "ARRAYREMOVE FLAG,USER_N,1", "cannot be negative"},
		{"remove zero valid", "#DIM USER_A,3", "USER_N=0", "ARRAYREMOVE USER_A,USER_N,1", ""},
		{"remove string end", "#DIMS USER_A,3", "USER_N=3", "ARRAYREMOVE USER_A,USER_N,1", ""},
		{"remove string beyond", "#DIMS USER_A,3", "USER_N=4", "ARRAYREMOVE USER_A,USER_N,1", "outside its target"},
		{"remove overflow", "#DIM USER_A,3", "USER_N=2147483647", "ARRAYREMOVE USER_A,1,USER_N", "arithmetic overflows"},
		{"remove no overflow", "#DIM USER_A,3", "USER_N=2147483647", "ARRAYREMOVE USER_A,0,USER_N", ""},
		{"sort tracked start", "#DIM USER_A,3", "USER_N=99", "ARRAYSORT USER_A,FORWARD,USER_N,1", "outside its target"},
		{"sort default count", "#DIM USER_A,3", "USER_N=99", "ARRAYSORT USER_A,FORWARD,USER_N", "outside its target"},
		{"sort tracked negative", "#DIM USER_A,3", "USER_N=-1", "ARRAYSORT USER_A,FORWARD,USER_N,1", "argument 3 cannot be negative"},
		{"sort system negative", "", "USER_N=-1", "ARRAYSORT FLAG,FORWARD,USER_N,1", "argument 3 cannot be negative"},
		{"sort count zero", "#DIM USER_A,3", "USER_N=99", "ARRAYSORT USER_A,FORWARD,USER_N,0", ""},
		{"sort dynamic count", "#DIM USER_A,3", "USER_N=2", "ARRAYSORT USER_A,FORWARD,2,USER_N", "range exceeds"},
		{"shift tracked start", "#DIM USER_A,3", "USER_N=99", "ARRAYSHIFT USER_A,1,0,USER_N,1", "outside its target"},
		{"shift tracked negative", "#DIM USER_A,3", "USER_N=-1", "ARRAYSHIFT USER_A,1,0,USER_N,1", "argument 4 cannot be negative"},
		{"shift system negative", "", "USER_N=-1", "ARRAYSHIFT FLAG,1,0,USER_N,1", "argument 4 cannot be negative"},
		{"shift tracked count", "#DIM USER_A,3", "USER_N=-1", "ARRAYSHIFT USER_A,1,0,0,USER_N", "argument 5 cannot be negative"},
		{"shift zero", "#DIM USER_A,3", "USER_N=99", "ARRAYSHIFT USER_A,0,0,USER_N,1", ""},
		{"shift min first", "#DIM USER_A,3", "USER_N=0", "ARRAYSHIFT USER_A,-2147483648,0,USER_N,1", "Int32.MinValue"},
		{"shift min defaults", "#DIM USER_A,3", "USER_N=-2147483648", "ARRAYSHIFT USER_A,USER_N,0", "Int32.MinValue"},
		{"shift min later start", "#DIM USER_A,3", "USER_N=99", "ARRAYSHIFT USER_A,-2147483648,0,USER_N,1", "outside its target"},
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range tests {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				source := "@MAIN\n" + test.declarations + "\n#DIM USER_N\n" + test.assignments + "\n" + test.command + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				var messages []string
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA156" || diagnostic.Code == "ERA138" || diagnostic.Code == "ERA146" {
						messages = append(messages, diagnostic.Message)
					}
				}
				if test.want == "" {
					if len(messages) != 0 {
						t.Fatalf("unexpected diagnostics: %+v", result.Diagnostics)
					}
				} else if len(messages) != 1 || !strings.Contains(messages[0], test.want) {
					t.Fatalf("expected %q once: %+v", test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestCharacterArrayCommandTrackedBounds(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, declaration, target, statement, expected string
			characters                                     int
		}{
			{"shift", "#DIM CHARADATA USER_C,3", "USER_C:0:0", "ARRAYSHIFT %s,1,0,USER_N,1", "ERA156", 1},
			{"sort", "#DIM CHARADATA USER_C,3", "USER_C:0:0", "ARRAYSORT %s,FORWARD,USER_N,1", "ERA156", 1},
			{"remove", "#DIM CHARADATA USER_C,3", "USER_C:0:0", "ARRAYREMOVE %s,USER_N,1", "ERA156", 1},
			{"string", "#DIMS CHARADATA USER_C,3", "USER_C:0:0", "ARRAYSHIFT %s,1,\"x\",USER_N,1", "ERA156", 1},
			{"implicit name", "#DIM CHARADATA USER_C,3", "USER_C", "ARRAYSHIFT %s,1,0,USER_N,1", "ERA156", 1},
			{"implicit index", "#DIM CHARADATA USER_C,3", "USER_C:0", "ARRAYSHIFT %s,1,0,USER_N,1", "ERA156", 1},
			{"missing character", "#DIM CHARADATA USER_C,3", "USER_C:1:0", "ARRAYSHIFT %s,1,0,USER_N,1", "", 1},
			{"static bound", "#DIM CHARADATA USER_C,3", "USER_C:0:0", "ARRAYSHIFT %s,1,0,99,1", "ERA156", 1},
			{"static bound missing character", "#DIM CHARADATA USER_C,3", "USER_C:1:0", "ARRAYSHIFT %s,1,0,99,1", "", 1},
			{"negative before character access", "#DIM CHARADATA USER_C,3", "USER_C:0:0", "ARRAYSHIFT %s,1,0,USER_N,1", "ERA156", 0},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte(test.declaration+"\n"), 0o600)
				value := 99
				if test.characters == 0 {
					value = -1
				}
				source := fmt.Sprintf("@MAIN\n#DIM USER_N\nDELALLCHARA\n%sTARGET=0\nUSER_N=%d\n%s\nRETURN\n",
					strings.Repeat("ADDVOIDCHARA\n", test.characters), value, fmt.Sprintf(test.statement, test.target))
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, diagnostic := range result.Diagnostics {
					found = found || diagnostic.Code == test.expected
					if diagnostic.Code == "ERA156" && test.expected != "ERA156" {
						t.Fatalf("unreached range error: %+v", result.Diagnostics)
					}
				}
				if test.expected != "" && !found {
					t.Fatalf("expected %s: %+v", test.expected, result.Diagnostics)
				}
			})
		}
	}
}

func TestArrayRemoveTrackedZeroCountFollowsEngine(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_A,3\n#DIM USER_N\nUSER_N=99\nARRAYREMOVE USER_A,USER_N,0\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA156"
			}
			if found != (engine == "emuera-em") {
				t.Fatalf("unexpected zero-count result: %+v", result.Diagnostics)
			}
		})
	}
}
