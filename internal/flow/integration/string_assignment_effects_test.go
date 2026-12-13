package integration

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestStringAssignmentEvaluatesOnlyExecutableExpressions(t *testing.T) {
	cases := []struct {
		name, assignment, tail string
		wantDivision           bool
	}{
		{"raw_literal_preserves_value", "USER_S = TOSTR(++USER_X)", "PRINTV 1/(USER_X-1)", false},
		{"raw_literal_preserves_zero", "USER_S = TOSTR(++USER_X)", "PRINTV 1/USER_X", true},
		{"evaluated_assignment_updates_value", "USER_S '= TOSTR(++USER_X)", "PRINTV 1/(USER_X-1)", true},
		{"formatted_expression_changes_value", "USER_S = {++USER_X}", "PRINTV 1/USER_X", false},
		{"target_selector_changes_value", "USER_S:++USER_X = text", "PRINTV 1/USER_X", false},
		{"plain_target_preserves_zero", "USER_S:0 = text", "PRINTV 1/USER_X", true},
		{"evaluated_operand_divides_by_zero", "USER_S '= TOSTR(1/USER_X)", "PRINTL done", true},
		{"evaluated_operand_nonzero", "USER_S '= TOSTR(1/1)", "PRINTL done", false},
		{"raw_operand_is_text", "USER_S = TOSTR(1/USER_X)", "PRINTL done", false},
	}
	for _, test := range cases {
		for _, level := range []string{"medium", "full"} {
			t.Run(test.name+"/"+level, func(t *testing.T) {
				root := t.TempDir()
				source := fmt.Sprintf("@MAIN\n#DIM USER_X\n#DIMS USER_S,3\nUSER_X = 0\n%s\n%s\nRETURN\n", test.assignment, test.tail)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: level, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				assertNoUnexpectedErrors(t, result, "ERA146")
				line := 6
				if test.name == "evaluated_operand_divides_by_zero" {
					line = 5
				}
				if got := hasDiagnostic(result, "ERA146", line); got != test.wantDivision {
					t.Fatalf("division at line %d = %t, want %t: %+v", line, got, test.wantDivision, result.Diagnostics)
				}
			})
		}
	}
}

func TestRawSystemStringAssignmentsDoNotEvaluateLiteralText(t *testing.T) {
	for _, target := range []string{"RESULTS", "LOCALS", "ARGS", "LOCALS@MAIN"} {
		t.Run(target, func(t *testing.T) {
			root := t.TempDir()
			source := fmt.Sprintf("@MAIN\n#DIM USER_X\nUSER_X = 0\n%s = TOSTR(++USER_X)\nPRINTV 1/(USER_X-1)\nRETURN\n", target)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result)
		})
	}
}

func TestStringReferenceMayAliasResult(t *testing.T) {
	for _, assignment := range []string{"USER_REF = after", `USER_REF '= "after"`} {
		t.Run(assignment, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\nCALL USER_F(RESULTS)\nRETURN\n@USER_F(USER_REF)\n#DIMS REF USER_REF,0\n#DIM USER_N\nUSER_N = 0\nRESULTS '= \"before\"\n" + assignment + "\nIF RESULTS == \"before\"\nPRINTL branch\nENDIF\nPRINTV 1/USER_N\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA146")
			if !hasDiagnostic(result, "ERA146", 13) {
				t.Fatalf("reference write lost an unrelated numeric fact: %+v", result.Diagnostics)
			}
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && diagnostic.Line == 10 && strings.Contains(diagnostic.Message, "provably true") {
					t.Fatalf("reference write preserved an aliased result: %+v", diagnostic)
				}
			}
		})
	}
}

func TestRawStringAssignmentDoesNotContaminateFunctionSummary(t *testing.T) {
	for _, test := range []struct {
		name, assignment string
		wantDivision     bool
	}{
		{"raw_text", "USER_S = TOSTR(++USER_X)", false},
		{"constant_write", "USER_S = text\nUSER_X = 1", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM USER_X\n"), 0o600)
			source := "@MAIN\n#DIM USER_N\nUSER_N = USER_SET()\nPRINTV 1/(USER_X-1)\nRETURN\n@USER_SET\n#FUNCTION\n#DIMS USER_S\nUSER_X = 0\n" + test.assignment + "\nRETURNF 1\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA146")
			if got := hasDiagnostic(result, "ERA146", 4); got != test.wantDivision {
				t.Fatalf("caller division = %t, want %t: %+v", got, test.wantDivision, result.Diagnostics)
			}
		})
	}
}

func TestRawStringFormattedCallMayChangeGlobal(t *testing.T) {
	for _, test := range []struct {
		name, expression string
		wantDivision     bool
	}{
		{"mutating_call", "USER_CHANGE()", false},
		{"literal", "1", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM USER_X\n"), 0o600)
			source := "@MAIN\n#DIMS USER_S\nUSER_X = 0\nUSER_S = {" + test.expression + "}\nPRINTV 1/USER_X\nRETURN\n@USER_CHANGE\n#FUNCTION\nUSER_X = 1\nRETURNF 1\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA146")
			if got := hasDiagnostic(result, "ERA146", 5); got != test.wantDivision {
				t.Fatalf("division = %t, want %t: %+v", got, test.wantDivision, result.Diagnostics)
			}
		})
	}
}

func TestFormattedStringExpressionDoesNotReplayMutation(t *testing.T) {
	for _, command := range []string{`PRINTS @"{++USER_X}"`, `USER_S '= @"{++USER_X}"`} {
		for _, divisor := range []string{"USER_X", "USER_X-2"} {
			t.Run(command+"/"+divisor, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_X\n#DIMS USER_S\nUSER_X = 0\n" + command + "\nPRINTV 1/(" + divisor + ")\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				assertNoUnexpectedErrors(t, result)
			})
		}
	}
}
