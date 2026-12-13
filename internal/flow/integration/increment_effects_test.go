package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestIncrementTargetCallsApplyEffectsBeforeMutation(t *testing.T) {
	for _, mutation := range []string{"USER_ARRAY:E()++", "USER_ARRAY:E()--", "++USER_ARRAY:E()", "--USER_ARRAY:E()", "  ++USER_ARRAY:E()"} {
		t.Run(mutation, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "global.erh"), []byte("#DIM USER_Y\n#DIM USER_ARRAY,3\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			source := "@E\n#FUNCTION\nUSER_Y = 1\nRETURNF 0\n@MAIN\nUSER_Y = 0\nUSER_ARRAY:0 = 0\n" + mutation + "\nIF USER_Y == 0\nPRINTL wrong\nENDIF\nRETURN\n"
			if err := os.WriteFile(filepath.Join(root, testMainFile), []byte(source), 0o644); err != nil {
				t.Fatal(err)
			}
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result)
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && strings.Contains(diagnostic.Message, "provably true") {
					t.Fatalf("increment call effect was lost: %+v", result.Diagnostics)
				}
			}
		})
	}
}

func TestIncrementTargetCallsApplyReferenceEffectsBeforeMutation(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "global.erh"), []byte("#DIM USER_ARRAY,3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	source := "@E(USER_REF)\n#FUNCTION\n#DIM REF USER_REF\nUSER_REF = 1\nRETURNF 0\n@MAIN\n#DIM USER_Y\nUSER_Y = 0\nUSER_ARRAY:0 = 0\nUSER_ARRAY:E(USER_Y)++\nIF USER_Y == 0\nPRINTL wrong\nENDIF\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, testMainFile), []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && strings.Contains(diagnostic.Message, "provably true") {
			t.Fatalf("increment REF call effect was lost: %+v", result.Diagnostics)
		}
	}
}

func TestSkipDispUsesPostfixArgumentValue(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_X\nUSER_X = 0\nSKIPDISP USER_X++\nINPUT\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, testMainFile), []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA215" {
			t.Fatalf("SKIPDISP used the incremented value: %+v", result.Diagnostics)
		}
	}
}

func TestExpressionIncrementPreservesValueAndPostState(t *testing.T) {
	cases := []struct {
		name         string
		body         string
		wantDivision bool
	}{
		{name: "prefix state", body: "PRINTV ++USER_X\nPRINTV 1 / USER_X", wantDivision: false},
		{name: "postfix state", body: "PRINTV USER_X++\nPRINTV 1 / USER_X", wantDivision: false},
		{name: "prefix value", body: "PRINTV 1 / (--USER_X)", wantDivision: true},
		{name: "call argument", body: "PRINTV ABS(--USER_X)\nPRINTV 1 / USER_X", wantDivision: true},
		{name: "selected conditional", body: "PRINTV 1 / (1 ? --USER_X # 1)", wantDivision: true},
		{name: "unselected conditional", body: "PRINTV 1 / (0 ? --USER_X # 1)", wantDivision: false},
	}
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		for _, test := range cases {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_X\nUSER_X = 1\nSKIPDISP 0\n" + test.body + "\nRETURN\n"
				if err := os.WriteFile(filepath.Join(root, testMainFile), []byte(source), 0o644); err != nil {
					t.Fatal(err)
				}
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				assertNoUnexpectedErrors(t, result, "ERA146")
				gotDivision := false
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA146" {
						gotDivision = true
						break
					}
				}
				if gotDivision != test.wantDivision {
					t.Fatalf("ERA146=%v, want %v: %+v", gotDivision, test.wantDivision, result.Diagnostics)
				}
			})
		}
	}
}

func TestSignedPostfixOutputUpdatesState(t *testing.T) {
	for _, test := range []struct {
		name       string
		expression string
		value      int
	}{
		{"plus increment", "+USER_X++", 1},
		{"minus increment", "-USER_X++", 2},
		{"plus decrement", "+USER_X--", -1},
		{"minus decrement", "-USER_X--", -2},
		{"grouped minus increment", "-(USER_X++)", 2},
	} {
		for _, engine := range []string{"common", testEngineEM, testEngine1824} {
			for _, branch := range []struct {
				operator string
				want     bool
			}{
				{"==", true},
				{"!=", false},
			} {
				t.Run(test.name+"/"+engine+"/"+branch.operator, func(t *testing.T) {
					root := t.TempDir()
					source := fmt.Sprintf("@MAIN\n#DIM USER_X\n#DIM USER_Z\nUSER_X=0\nUSER_Z=0\nSKIPDISP 0\nPRINTV %s\nIF USER_X %s %d\nPRINTV 1/USER_Z\nENDIF\nRETURN\n", test.expression, branch.operator, test.value)
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full"})
					if err != nil {
						t.Fatal(err)
					}
					assertNoUnexpectedErrors(t, result, "ERA146")
					if got := hasDiagnostic(result, "ERA146", 9); got != branch.want {
						t.Fatalf("division diagnostic = %t, want %t: %+v", got, branch.want, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestIncrementWithFunctionIndexDoesNotReverseEffects(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "global.erh"), []byte("#DIM USER_ARRAY, 3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	source := "@E\n#FUNCTION\nUSER_ARRAY:0 = 2\nRETURNF 0\n@MAIN\nUSER_ARRAY:0 = 0\nPRINTV ++USER_ARRAY:E()\nIF USER_ARRAY:0 == 2\nPRINTL wrong\nENDIF\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, testMainFile), []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && strings.Contains(diagnostic.Message, "provably true") {
			t.Fatalf("function effect was applied after increment: %+v", result.Diagnostics)
		}
	}
}

func TestMutatingComparisonsPreserveSourceAndReturnPaths(t *testing.T) {
	for _, test := range []struct {
		name, body string
		division   bool
	}{
		{"branch", "IF COUNTER++ >= 0 || COUNTER++ < 0\nPRINTL yes\nELSE\nPRINTV 1 / ZERO\nENDIF\nRETURN\n", true},
		{"loop", "WHILE COUNTER++ >= 0 || COUNTER++ < 0\nPRINTL body\nWEND\nPRINTL callee-live\nRETURN\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\nCALL CHECK, -1\nPRINTL caller-live\nRETURN\n@CHECK(COUNTER)\n#DIM COUNTER\n#DIM ZERO\nZERO = 0\n" + test.body
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				for _, level := range []string{"medium", "full"} {
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: level})
					if err != nil {
						t.Fatal(err)
					}
					if hasAnyDiagnostic(result, "ERA200") || hasAnyDiagnostic(result, "ERA146") != test.division {
						t.Fatalf("%s/%s: mutating condition pruned executable source: %+v", engine, level, result.Diagnostics)
					}
				}
			}
		})
	}
}
