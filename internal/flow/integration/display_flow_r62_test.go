package integration

import (
	"fmt"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestDisplaySavedStateSurvivesEndNoSkip(t *testing.T) {
	for _, test := range []struct {
		name, first, jump string
		want              int
	}{
		{"saved on, jump", "1", "GOTO INSIDE\n", 16},
		{"saved off, jump", "0", "GOTO INSIDE\n", 13},
		{"saved on, normal entry", "1", "", 12},
	} {
		for _, engine := range []string{"common", testEngineEM, testEngine1824} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				source := fmt.Sprintf("@MAIN\n#DIM USER_Z\n#DIM USER_L\nUSER_Z=0\nSKIPDISP %s\nNOSKIP\nENDNOSKIP\nSKIPDISP 0\n%sNOSKIP\n$INSIDE\nENDNOSKIP\nPRINTV 1/USER_Z\nSKIPDISP 0\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n", test.first, test.jump)
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				found := 0
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA146" {
						found++
					}
				}
				if found != 1 || !hasDiagnostic(result, "ERA146", test.want) {
					t.Fatalf("missing reached divisor: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestSkipDispResultWriteReachesLaterExpression(t *testing.T) {
	for _, test := range []struct {
		name, skip string
		want       bool
	}{
		{"sets zero", "0", true},
		{"sets one", "1", false},
		{"tracked zero", "USER_I", true},
		{"tracked expression", "1+USER_I", false},
	} {
		for _, engine := range []string{"common", testEngineEM, testEngine1824} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_W\n#DIM USER_I\nUSER_I=0\nRESULT=1\nSKIPDISP " + test.skip + "\nUSER_W=RESULT\nSKIPDISP 0\nPRINTV 1/USER_W\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if got := hasDiagnostic(result, "ERA146", 9); got != test.want {
					t.Fatalf("divisor = %t, want %t: %+v", got, test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestTerminalOutputOnlyPreservesSkippedEffects(t *testing.T) {
	for _, test := range []struct {
		name, first string
		z           int
		tail        bool
	}{
		{"different divisor", "++USER_W", 0, true},
		{"same divisor", "++USER_Z", 0, true},
		{"completing output", "++USER_W", 1, false},
	} {
		for _, engine := range []string{"common", testEngineEM, testEngine1824} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				source := fmt.Sprintf("@MAIN\n#DIM USER_Z\n#DIM USER_W\nUSER_Z=%d\nUSER_W=0\nIF RAND:2\nSKIPDISP 1\nELSE\nSKIPDISP 0\nENDIF\nPRINTV %s,1/USER_Z\nSKIPDISP 0\nPRINTV 1/USER_W\nRETURN\n", test.z, test.first)
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if got := hasDiagnostic(result, "ERA146", 13); got != test.tail {
					t.Fatalf("continuation divisor = %t, want %t: %+v", got, test.tail, result.Diagnostics)
				}
			})
		}
	}
}

func TestTerminalFormattedOutputPreservesSkippedEffects(t *testing.T) {
	for _, output := range []string{"PRINTFORM {++USER_W}{1/USER_Z}", `PRINTV STRLENS(@"{++USER_W}"),1/USER_Z`} {
		for _, engine := range []string{"common", testEngineEM, testEngine1824} {
			t.Run(output+"/"+engine, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_Z\n#DIM USER_W\nUSER_Z=0\nUSER_W=0\nIF RAND:2\nSKIPDISP 1\nELSE\nSKIPDISP 0\nENDIF\n" + output + "\nSKIPDISP 0\nPRINTV 1/USER_W\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if !hasDiagnostic(result, "ERA146", 11) || !hasDiagnostic(result, "ERA146", 13) {
					t.Fatalf("missing failure on active or skipped path: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestDisplayUsesProvenBranchAndOperandValues(t *testing.T) {
	for _, test := range []struct {
		name, setup string
		first, tail bool
	}{
		{"tracked on", "USER_I=1\nSKIPDISP USER_I\n", false, true},
		{"tracked off", "USER_I=0\nSKIPDISP USER_I\n", true, false},
		{"true branch", "USER_I=1\nIF USER_I\nSKIPDISP 1\nELSE\nSKIPDISP 0\nENDIF\n", false, true},
		{"false branch", "USER_I=0\nIF USER_I\nSKIPDISP 1\nELSE\nSKIPDISP 0\nENDIF\n", true, false},
	} {
		for _, engine := range []string{"common", testEngineEM, testEngine1824} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				prefix := "@MAIN\n#DIM USER_I\n#DIM USER_Z\nUSER_Z=0\n" + test.setup
				source := prefix + "PRINTV 1/USER_Z\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n"
				first := 1
				for _, ch := range prefix {
					if ch == '\n' {
						first++
					}
				}
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(result, "ERA146", first) != test.first || hasDiagnostic(result, "ERA146", first+2) != test.tail {
					t.Fatalf("incorrect display path: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestDisplayResultSourceLineageTerminatesWithCycles(t *testing.T) {
	source := "@MAIN\n#DIM USER_I\n#DIM USER_W\nRESULT=0\nUSER_I=RESULT\nSKIPDISP USER_I\nUSER_W=RESULT\nPRINTV 1/USER_W\nRETURN\n"
	analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
}

func TestDisplayRefinementRevisitsLaterBranch(t *testing.T) {
	for _, test := range []struct {
		name         string
		condition    int
		output, tail bool
	}{
		{"initial output skipped", 1, false, true},
		{"initial output runs", 0, true, false},
	} {
		for _, engine := range []string{"common", testEngineEM, testEngine1824} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				source := fmt.Sprintf("@MAIN\n#DIM USER_I\n#DIM USER_W\n#DIM USER_Z\nUSER_I=%d\nUSER_W=0\nUSER_Z=0\nIF USER_I\nSKIPDISP 1\nELSE\nSKIPDISP 0\nENDIF\nPRINTV ++USER_W\nIF USER_W\nSKIPDISP 0\nELSE\nSKIPDISP 1\nENDIF\nPRINTV 1/USER_Z\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n", test.condition)
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(result, "ERA146", 19) != test.output || hasDiagnostic(result, "ERA146", 21) != test.tail {
					t.Fatalf("incorrect display convergence: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestSkipDispResultUsesConstantDeclaration(t *testing.T) {
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		t.Run(engine, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_W\n#DIM CONST USER_I=0\nRESULT=1\nSKIPDISP USER_I\nUSER_W=RESULT\nSKIPDISP 0\nPRINTV 1/USER_W\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			if !hasDiagnostic(result, "ERA146", 8) {
				t.Fatalf("missing reached divisor: %+v", result.Diagnostics)
			}
		})
	}
}
