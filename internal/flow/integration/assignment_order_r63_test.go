package integration

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestAssignmentBatchAndCompoundFailures(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, global, declaration, setup, statement string
			firstCode                                   string
			first, tail                                 bool
		}{
			{"compound index after divisor", "", "#DIM USER_A,4\n", "USER_I=4\nUSER_Z=0\n", "USER_A:USER_I/=USER_Z", "ERA146", true, false},
			{"compound index with valid divisor", "", "#DIM USER_A,4\n", "USER_I=4\nUSER_Z=1\n", "USER_A:USER_I/=USER_Z", "ERA138", true, false},
			{"literal compound index before divisor", "", "#DIM USER_A,4\n", "USER_Z=0\n", "USER_A:4/=USER_Z", "ERA138", true, false},
			{"compound mutation", "", "#DIM USER_A,4\n", "USER_Z=1\n", "USER_A:0/=--USER_Z", "ERA146", true, false},
			{"character compound", "#DIM CHARADATA USER_CA,4\n", "", "DELALLCHARA\nADDVOIDCHARA\nUSER_Z=0\n", "USER_CA:0:0/=USER_Z", "ERA146", true, false},
			{"numeric rank two span", "", "#DIM USER_A,2,3\n", "", "USER_A:0:2=1,2", "ERA138", true, false},
			{"string rank two span", "", "#DIMS USER_A,2,3\n", "", "USER_A:0:2 '= \"a\",\"b\"", "ERA138", true, false},
			{"numeric rank two in range", "", "#DIM USER_A,2,3\n", "", "USER_A:0:1=1,2", "", false, true},
			{"character span", "#DIM CHARADATA USER_A,4\n", "", "DELALLCHARA\nADDVOIDCHARA\n", "USER_A:0:3=1,2", "ERA138", true, false},
			{"character span valid", "#DIM CHARADATA USER_A,4\n", "", "DELALLCHARA\nADDVOIDCHARA\n", "USER_A:0:2=1,2", "", false, true},
			{"batch mutation", "", "#DIM USER_A,4\n", "USER_I=0\n", "USER_A:1=++USER_I,2,3,4", "ERA138", true, false},
			{"compound overflow", "", "", "USER_I=-9223372036854775807-1\nUSER_Z=-1\n", "USER_I/=USER_Z", "ERA156", true, false},
			{"compound nonoverflow", "", "", "USER_I=-9223372036854775807-1\nUSER_Z=-2\n", "USER_I/=USER_Z", "", false, true},
		} {
			t.Run(fmt.Sprintf("%s/%s", engine, test.name), func(t *testing.T) {
				root := t.TempDir()
				if test.global != "" {
					mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte(test.global), 0o600)
				}
				prefix := "@MAIN\n#DIM USER_I\n#DIM USER_Z\n#DIM USER_L\n" + test.declaration + "SKIPDISP 0\n" + test.setup
				line := 1 + strings.Count(prefix, "\n")
				source := prefix + test.statement + "\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil || test.first && !hasDiagnostic(result, test.firstCode, line) ||
					hasDiagnostic(result, "ERA146", line+2) != test.tail {
					t.Fatalf("got %v: %+v", err, result.Diagnostics)
				}
				if test.firstCode == "ERA146" && hasDiagnostic(result, "ERA138", line) {
					t.Fatalf("unexpected earlier bounds error: %+v", result.Diagnostics)
				}
				if test.first && test.firstCode != "ERA146" && hasDiagnostic(result, "ERA146", line) {
					t.Fatalf("unexpected later division error: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestArrayCommandFirstFailureAfterMutation(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, setup, command, want string
			tail                       bool
		}{
			{"shift creates zero", "USER_Z=1", "ARRAYSHIFT USER_A,USER_Z--,1/USER_Z,0,3", "ERA146", false},
			{"start creates zero", "USER_Z=1", "ARRAYSHIFT USER_A,1,1/USER_Z,--USER_Z,3", "ERA146", false},
			{"count creates zero", "USER_Z=1", "ARRAYSHIFT USER_A,1,1/USER_Z,0,USER_Z--", "ERA146", false},
			{"shift skips fill", "USER_Z=1", "ARRAYSHIFT USER_A,--USER_Z,1/USER_Z,0,3", "", true},
			{"start becomes positive", "USER_Z=0", "ARRAYSHIFT USER_A,1,1/USER_Z,++USER_Z,3", "", true},
			{"negative start", "USER_Z=0", "ARRAYSHIFT USER_A,1,1/USER_Z,--USER_Z,3", "ERA156", false},
			{"bad shift fill", "USER_Z=0", "ARRAYSHIFT USER_A,1,\"bad\",0,3", "ERA156", false},
			{"bad remove start", "USER_Z=0", "ARRAYREMOVE USER_A,\"bad\",1", "ERA156", false},
			{"bad varset fill", "USER_Z=0", "VARSET USER_A,\"bad\",0,3", "ERA156", false},
		} {
			t.Run(fmt.Sprintf("%s/%s", engine, test.name), func(t *testing.T) {
				source := "@MAIN\n#DIM USER_A,4\n#DIM USER_Z\n#DIM USER_L\nSKIPDISP 0\n" + test.setup + "\n" +
					test.command + "\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if test.want != "" && !hasDiagnostic(result, test.want, 7) || hasDiagnostic(result, "ERA146", 9) != test.tail {
					t.Fatalf("%+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestBatchConstructionStopsAtFirstFailure(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, declaration, statement, want string
		}{
			{"divide before wrong type", "#DIM USER_A,4", "USER_A:0=1,1/0,\"bad\"", "ERA146"},
			{"wrong type before divide", "#DIMS USER_A,4", "USER_A:0 '= 1,TOSTR(1/0)", "ERA159"},
			{"target before divide", "#DIM USER_A,4", "USER_A:4=1,1/0,\"bad\"", "ERA138"},
			{"target before wrong type", "#DIMS USER_A,4", "USER_A:4 '= 1,TOSTR(1/0)", "ERA138"},
		} {
			t.Run(fmt.Sprintf("%s/%s", engine, test.name), func(t *testing.T) {
				source := "@MAIN\n" + test.declaration + "\n#DIM USER_L\nSKIPDISP 0\n" + test.statement + "\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if !hasDiagnostic(result, test.want, 5) || hasDiagnostic(result, "ERA146", 7) ||
					test.want != "ERA146" && hasDiagnostic(result, "ERA146", 5) {
					t.Fatalf("%+v", result.Diagnostics)
				}
			})
		}
	}
}
