package integration

import (
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestEvaluatedCallActualsDoNotPublishStaleZero(t *testing.T) {
	for _, test := range []struct {
		name, actual, initial string
		wantDivision          bool
	}{
		{name: "formatted method", actual: `STRFORM("{USER_VALUE++}")`, initial: "0"},
		{name: "formatted literal", actual: `@"{USER_VALUE++}"`, initial: "0"},
		{name: "disjoint", actual: `STRFORM("{USER_OTHER++}")`, initial: "1"},
		{name: "literal", actual: `STRFORM("plain")`, initial: "1"},
		{name: "zero control", actual: `STRFORM("plain")`, initial: "0", wantDivision: true},
	} {
		for _, engine := range []string{"common", testEngineEM, testEngine1824} {
			for _, level := range []string{"heavy", "full"} {
				t.Run(test.name+"/"+engine+"/"+level, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM GLOBAL USER_VALUE\n#DIM GLOBAL USER_OTHER\n"), 0o600)
					source := "@SAFE(USER_TEXT)\n#DIMS USER_TEXT\n#FUNCTIONS\nRETURNF USER_TEXT\n@MAIN\nUSER_VALUE = " + test.initial + "\nUSER_OTHER = 0\nCALLF SAFE, " + test.actual + "\nIF USER_VALUE == 0\nPRINTL stale\nENDIF\nPRINTV 1 / USER_VALUE\nRETURN\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: level})
					if err != nil {
						t.Fatal(err)
					}
					assertNoUnexpectedErrors(t, result, "ERA146")
					if got := hasDiagnostic(result, "ERA146", 12); got != test.wantDivision {
						t.Fatalf("ERA146=%v, want %v: %+v", got, test.wantDivision, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestFormCallPreservesValuesAcrossEvaluatedActuals(t *testing.T) {
	for _, test := range []struct {
		name, command, actual string
		want                  bool
	}{
		{"static", "CALL USER_F", "USER_A:1+0", true},
		{"literal", "CALLFORM USER_F", "USER_A:1+0", true},
		{"dynamic", "CALLFORM %USER_S%", "USER_A:1+0", true},
		{"optional", "TRYCALLFORM %USER_S%", "USER_A:1+0", true},
		{"constant choice", `TRYCALLFORM \@1?USER_F#OTHER\@`, "USER_A:1+0", true},
		{"mutating choice", `TRYCALLFORM \@++USER_A:1?USER_F#USER_F\@`, "1", false},
		{"optional literal", "TRYCALLFORM USER_F", "USER_A:1+0", true},
		{"division", "CALLFORM %USER_S%", "1/USER_A:1", true},
		{"mutation", "CALLFORM %USER_S%", "USER_A:1++", false},
		{"optional mutation", "TRYCALLFORM %USER_S%", "USER_A:1++", false},
	} {
		for _, engine := range []string{"common", testEngineEM, testEngine1824} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				source := "@MAIN\n#DIMS USER_S\n#DIM USER_A,3\nUSER_S '= \"USER_F\"\nUSER_A:1=1\n" + test.command + "," + test.actual + "\nPRINTV 1/(USER_A:1-1)\nRETURN\n@USER_F(ARG=0)\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				assertNoUnexpectedErrors(t, result, "ERA146")
				if got := hasDiagnostic(result, "ERA146", 7); got != test.want {
					t.Fatalf("ERA146=%v, want %v: %+v", got, test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestFormCallPreservationRejectsMutatingReference(t *testing.T) {
	const source = "@MAIN\n#DIMS USER_S\n#DIM USER_A,3\nUSER_S '= \"USER_F\"\nUSER_A:1=1\nCALLFORM %USER_S%,USER_A:1\nPRINTV 1/(USER_A:1-1)\nRETURN\n@USER_F(USER_REF)\n#DIM REF USER_REF\nUSER_REF:1=2\nRETURN\n"
	result := analyzeSource(t, source, model.Config{World: "closed", AnalysisLevel: "full"})
	assertNoUnexpectedErrors(t, result)
	if hasDiagnostic(result, "ERA146", 7) {
		t.Fatalf("a REF write retained a stale value: %+v", result.Diagnostics)
	}
}

func TestFormCallPreservationRejectsMutatingTarget(t *testing.T) {
	const source = "@MAIN\n#DIM USER_A,3\nUSER_A:1=1\nCALLFORM USER_F_{USER_A:1++}\nPRINTV 1/(USER_A:1-1)\nRETURN\n@USER_F_1\nRETURN\n"
	result := analyzeSource(t, source, model.Config{World: "closed", AnalysisLevel: "full"})
	assertNoUnexpectedErrors(t, result)
	if hasDiagnostic(result, "ERA146", 5) {
		t.Fatalf("a target expression changed the array element: %+v", result.Diagnostics)
	}
}

func TestConditionalFormCallPreservesEvaluatedValues(t *testing.T) {
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		for _, world := range []string{"open", "closed"} {
			t.Run(engine+"/"+world, func(t *testing.T) {
				const source = "@MAIN\n#DIMS USER_S\n#DIM USER_A,3\nUSER_S '= \"USER_F\"\nUSER_A:1=1\nTRYCCALLFORM %USER_S%,USER_A:1+0\nPRINTL called\nCATCH\nPRINTL missing\nENDCATCH\nPRINTV 1/(USER_A:1-1)\nRETURN\n@USER_F(ARG=0)\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: world, AnalysisLevel: "full"})
				assertNoUnexpectedErrors(t, result, "ERA146")
				if !hasDiagnostic(result, "ERA146", 11) {
					t.Fatalf("known call did not preserve the array element: %+v", result.Diagnostics)
				}
			})
		}
	}
}
