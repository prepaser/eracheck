package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRejectedNestedCallDoesNotReachCaller(t *testing.T) {
	for _, expr := range []string{"STRLENS(USER_F())", "1+STRLENS(USER_F())", "ABS(STRLENS(USER_F()))"} {
		t.Run(expr, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_G=0\nUSER_Z=0\nUSER_N=" + expr + "\nPRINTV 1/USER_Z\nRETURN\n@USER_F()\n#FUNCTION\nUSER_G++\nRETURNF 1\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA178", 6) || hasDiagnostic(result, "ERA146", 7) {
				t.Fatalf("unexpected diagnostics: %+v", result.Diagnostics)
			}
		})
	}
}

func TestSummaryGlobalUpdatesAndConstantActuals(t *testing.T) {
	for _, update := range []string{"USER_G++", "USER_G+=1", "USER_G=USER_G+1", "USER_G=1+USER_G"} {
		for _, actual := range []string{"1", "-1", "1+0"} {
			t.Run(update+"/"+actual, func(t *testing.T) {
				root := t.TempDir()
				source := fmt.Sprintf("@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_G=0\nUSER_Z=0\nUSER_N=USER_F(%s)\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nIF USER_G!=1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F(ARG)\n#FUNCTION\n%s\nRETURNF 0\n", actual, update)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
				if err != nil {
					t.Fatal(err)
				}
				if !hasDiagnostic(result, "ERA146", 8) || hasDiagnostic(result, "ERA146", 11) {
					t.Fatalf("unexpected diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestConditionalFormattedCallEffects(t *testing.T) {
	for _, tc := range []struct {
		name, output, value, assignment string
		want                            bool
	}{
		{"skipped writer", "USER_S = \\@USER_T?{USER_F()}#none\\@", "0", "1", true},
		{"reached writer removes zero", "USER_S = \\@USER_T?{USER_F()}#none\\@", "1", "1", false},
		{"reached writer", "USER_S = \\@USER_T?{USER_F()}#none\\@", "1", "0", true},
		{"skipped writer keeps nonzero", "USER_S = \\@USER_T?{USER_F()}#none\\@", "0", "0", false},
		{"skipped output", "PRINTFORM \\@USER_T?{USER_F()}#none\\@", "0", "1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			value := "0"
			if tc.assignment == "0" {
				value = "1"
			}
			source := "@MAIN\n#DIM USER_T\n#DIMS USER_S\nUSER_T=" + tc.value + "\nUSER_Z=" + value + "\nSKIPDISP 0\n" + tc.output + "\nPRINTV 1/USER_Z\nRETURN\n@USER_F()\n#FUNCTION\nUSER_Z=" + tc.assignment + "\nRETURNF 0\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_Z\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA146", 8); got != tc.want {
				t.Fatalf("diagnostic = %v, want %v: %+v", got, tc.want, result.Diagnostics)
			}
		})
	}
}

func TestMutatingActualPreservesUnrelatedGlobal(t *testing.T) {
	for _, tc := range []struct{ actual, want string }{{"++USER_X", "1"}, {"++USER_G", "2"}} {
		t.Run(tc.actual, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\nUSER_G=0\nUSER_X=0\nUSER_Z=0\nUSER_N=USER_F(" + tc.actual + ")\nPRINTV 1/USER_Z\nIF USER_G!=" + tc.want + "\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F(ARG)\n#FUNCTION\nUSER_G++\nRETURNF 1\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n#DIM USER_X\n#DIM USER_Z\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA146", 7) || hasDiagnostic(result, "ERA146", 9) {
				t.Fatalf("missing unrelated zero divisor: %+v", result.Diagnostics)
			}
		})
	}
}

func TestSkippedFormattedCallPreservesPrivateFact(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_T\n#DIM USER_Z\n#DIMS USER_S\nUSER_T=0\nUSER_Z=0\nUSER_S=\\@USER_T?{USER_F()}#none\\@\nPRINTV 1/USER_Z\nRETURN\n@USER_F()\n#FUNCTION\nUSER_Z=1\nRETURNF 0\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 8) {
		t.Fatalf("missing private zero divisor: %+v", result.Diagnostics)
	}
}
