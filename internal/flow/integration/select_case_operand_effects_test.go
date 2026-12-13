package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestSelectCaseEvaluatedOperandEffects(t *testing.T) {
	for _, test := range []struct {
		name, selector, clause string
		fault                  bool
	}{
		{"later-prefix", "0", "1, ++USER_X", false},
		{"first-match", "1", "1, ++USER_X", true},
		{"pure-builtin-after-match", "1", "1, ABS(2)", true},
		{"range-lower-skips-upper", "-1", "0 TO ++USER_X", true},
		{"lowercase-range-skips-upper", "-1", "0 to ++USER_X", true},
		{"range-upper-evaluated", "0", "0 TO ++USER_X", false},
		{"postfix", "2", "0 TO USER_X++", false},
		{"unknown-selector", "RAND(2)", "0, ++USER_X", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := fmt.Sprintf("@MAIN\n#DIM USER_X\nUSER_X=0\nSELECTCASE %s\nCASE %s\nPRINTL selected\nENDSELECT\nPRINTV 1/USER_X\nRETURN\n", test.selector, test.clause)
			mustWriteFile(t, filepath.Join(root, "main.erb"), []byte(source), 0600)
			for _, engine := range []string{"common", testEngineEM, testEngine1824} {
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA146", 8); got != test.fault {
					t.Fatalf("engine=%s expected fault=%v: %#v", engine, test.fault, result.Diagnostics)
				}
			}
		})
	}
}

func TestSelectCaseUserMethodEffects(t *testing.T) {
	for _, test := range []struct {
		selector string
		fault    bool
	}{{"0", false}, {"1", true}} {
		t.Run(test.selector, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_X\n"), 0600)
			source := fmt.Sprintf("@MAIN\nUSER_X=0\nSELECTCASE %s\nCASE 1, CHANGE()\nPRINTL selected\nENDSELECT\nPRINTV 1/USER_X\nRETURN\n@CHANGE\n#FUNCTION\nUSER_X=1\nRETURNF 1\n", test.selector)
			mustWriteFile(t, filepath.Join(root, "main.erb"), []byte(source), 0600)
			for _, engine := range []string{"common", testEngineEM, testEngine1824} {
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA146", 7); got != test.fault {
					t.Fatalf("engine=%s expected fault=%v: %#v", engine, test.fault, result.Diagnostics)
				}
			}
		})
	}
}

func TestSelectCaseConstructionDoesNotReachLaterBody(t *testing.T) {
	root := t.TempDir()
	source := "@SYSTEM_TITLE\n#DIM USER_X\nSELECTCASE 1\nCASE 1\nQUIT\nCASE 2, GETNUM(ITEMPRICE,\"KEY\",++USER_X)\nPRINTV 1/0\nENDSELECT\nQUIT\n"
	mustWriteFile(t, filepath.Join(root, "main.erb"), []byte(source), 0600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 7) {
		t.Fatalf("unreachable CASE body reported a runtime error: %#v", result.Diagnostics)
	}
}

func TestSelectCaseConditionalUserMethodDoesNotProduceExactState(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "global.erh"), []byte("#DIM USER_X=0\n"), 0600)
	source := "@MAIN\n#DIM USER_Y\nUSER_X=0\nUSER_Y=RAND(2)\nSELECTCASE USER_Y\nCASE 0, CHANGE()\nPRINTL selected\nENDSELECT\nPRINTV 1/(USER_X-1)\nRETURN\n@CHANGE\n#FUNCTION\nUSER_X=1\nRETURNF 1\n"
	mustWriteFile(t, filepath.Join(root, "main.erb"), []byte(source), 0600)
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, Proofs: true})
		if err != nil {
			t.Fatal(err)
		}
		if hasDiagnostic(result, "ERA146", 9) {
			t.Fatalf("engine=%s conditional CASE effect was treated as definite: %#v", engine, result.Diagnostics)
		}
	}
}

func TestSelectCaseConstructionRespectsBuiltinOverride(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_X\nUSER_X=0\nSELECTCASE 1\nCASE 1, ABS(2)\nPRINTL selected\nENDSELECT\nPRINTV 1/USER_X\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, "main.erb"), []byte(source), 0600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true, Builtins: map[string]bool{"ABS": true}})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 8) {
		t.Fatalf("unknown builtin override was treated as construction-pure: %#v", result.Diagnostics)
	}
}
