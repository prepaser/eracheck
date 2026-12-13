package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestSkipDisplayRestoredUserFlagAndReachability(t *testing.T) {
	cases := []struct {
		name, source string
		want         bool
	}{
		{"restored-user-off", "SKIPDISP 1\nNOSKIP\nSKIPDISP 0\nENDNOSKIP\nINPUT 7", false},
		{"restored-user-on", "SKIPDISP 1\nNOSKIP\nSKIPDISP 1\nENDNOSKIP\nINPUT 7", true},
		{"unreachable", "USER_X=0\nIF USER_X\nSKIPDISP 1\nINPUT 7\nENDIF", false},
		{"reachable", "USER_X=1\nIF USER_X\nSKIPDISP 1\nINPUT 7\nENDIF", true},
	}
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		for _, test := range cases {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_X\n" + test.source + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				got := false
				for _, diagnostic := range result.Diagnostics {
					got = got || diagnostic.Code == "ERA215"
				}
				if got != test.want {
					t.Fatalf("ERA215=%v, want %v: %+v", got, test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestSkipDisplayNestedIncrementState(t *testing.T) {
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		for _, skip := range []string{"0", "1", "ARG"} {
			for _, offset := range []int{0, 1} {
				t.Run(fmt.Sprintf("%s/%s/%d", engine, skip, offset), func(t *testing.T) {
					root := t.TempDir()
					source := fmt.Sprintf("@MAIN(ARG)\n#DIM USER_X\nUSER_X=0\nSKIPDISP %s\nPRINTV ABS(++USER_X)\nSKIPDISP 0\nPRINTV 1/(USER_X-%d)\nRETURN\n", skip, offset)
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, Proofs: true})
					if err != nil {
						t.Fatal(err)
					}
					want := skip == "0" && offset == 1 || skip == "1" && offset == 0
					if got := hasDiagnostic(result, "ERA146", 7); got != want {
						t.Fatalf("ERA146=%v, want %v: %+v", got, want, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestSkippedTimedOneInputChecksConstructionOnly(t *testing.T) {
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		for _, command := range []string{"TONEINPUT", "TONEINPUTS"} {
			t.Run(engine+"/"+command, func(t *testing.T) {
				root := t.TempDir()
				value := "1/USER_X"
				if command == "TONEINPUTS" {
					value = "TOSTR(" + value + ")"
				}
				source := "@MAIN\n#DIM USER_X\nUSER_X=0\nSKIPDISP 1\n" + command + " 10," + value + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				if !hasDiagnostic(result, "ERA215", 5) || hasDiagnostic(result, "ERA146", 5) {
					t.Fatalf("unexpected skipped input diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestSkippedOutputConstructionCanChangeDisplayState(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0600)
	source := "@SET_SKIP\n#FUNCTION\nSKIPDISP 0\nRETURNF 1\n@MAIN\n#DIM USER_X\nUSER_X=0\nSKIPDISP 1\nPRINTV GETNUM(ITEMPRICE,\"KEY\",SET_SKIP())\nPRINTV ABS(++USER_X)\nSKIPDISP 0\nPRINTV 1/USER_X\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if hasDiagnostic(result, "ERA146", 12) {
		t.Fatalf("construction-time call was ignored: %+v", result.Diagnostics)
	}
}
