package integration

import (
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestConditionalBuiltinEvaluationSkipsUnreachedArguments(t *testing.T) {
	cases := []struct {
		name   string
		source string
		want   bool
	}{
		{"empty EncodeToUni", "LOCAL = ENCODETOUNI(\"\", 1 / USER_D)", false},
		{"nonempty EncodeToUni", "LOCAL = ENCODETOUNI(\"x\", 1 / USER_D)", true},
		{"integer Allsames mismatch", "LOCAL = ALLSAMES(1, 2, 1 / USER_D)", false},
		{"integer Allsames match", "LOCAL = ALLSAMES(1, 1, 1 / USER_D)", true},
		{"string Allsames mismatch", "LOCAL = ALLSAMES(\"x\", \"y\", TOSTR(1 / USER_D))", false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_D\nUSER_D = 0\n" + test.source + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "medium"})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA146", 4); got != test.want {
					t.Fatalf("%s: ERA146 = %v, want %v: %+v", engine, got, test.want, result.Diagnostics)
				}
			}
		})
	}
}

func TestActivationGuardedArgumentsPreservePossibleWrites(t *testing.T) {
	for _, name := range []string{"GETKEY", "GETKEYTRIGGERED"} {
		for _, expression := range []string{name + " ++USER_N", "USER_R=" + name + "(++USER_N)"} {
			for _, level := range []string{"medium", "heavy", "full"} {
				t.Run(name+"/"+expression+"/"+level, func(t *testing.T) {
					root := t.TempDir()
					source := "@MAIN\n#DIM USER_N\n#DIM USER_R\nUSER_N=0\n" + expression + "\nIF USER_N==0\nPRINTL hit\nENDIF\nPRINTV 1/USER_N\nRETURN\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: level})
					if err != nil {
						t.Fatal(err)
					}
					for _, d := range result.Diagnostics {
						if d.Code == "ERA146" || d.Code == "ERA200" {
							t.Fatalf("conditional write ignored: %+v", result.Diagnostics)
						}
					}
				})
			}
		}
	}
}

func TestActivationGuardedArgumentFault(t *testing.T) {
	for _, test := range []struct {
		name, argument, definition string
		line                       int
	}{
		{"read", "USER_N", "", 9},
		{"conditional fault", "1/USER_N", "", 0},
		{"overridden method", "1/USER_N", "@GETKEY(ARG)\n#FUNCTION\nRETURNF ARG\n", 5},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n#DIM USER_R\nUSER_N=0\nUSER_R=GETKEY(" + test.argument + ")\nIF USER_N==0\nPRINTL hit\nENDIF\nPRINTV 1/USER_N\nRETURN\n" + test.definition
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA146", 5) != (test.line == 5) || test.line != 0 && hasDiagnostic(result, "ERA146", 9) != (test.line == 9) {
				t.Fatalf("expected division at line %d: %+v", test.line, result.Diagnostics)
			}
		})
	}
}
