package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestTerminalRecursiveCall(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		fails      bool
	}{
		{"self", "@USER_F(USER_N)\n#FUNCTION\n#DIM DYNAMIC USER_N\nIF USER_N==0\nRETURNF 1/USER_N\nELSE\nRETURNF USER_F(USER_N-1)\nENDIF\n", true},
		{"mutual", "@USER_F(USER_N)\n#FUNCTION\n#DIM DYNAMIC USER_N\nIF USER_N==0\nRETURNF 1/USER_N\nELSE\nRETURNF USER_H(USER_N-1)\nENDIF\n@USER_H(USER_N)\n#FUNCTION\n#DIM DYNAMIC USER_N\nIF USER_N==0\nRETURNF 1/USER_N\nELSE\nRETURNF USER_F(USER_N-1)\nENDIF\n", true},
		{"static shared", "@USER_F(USER_N)\n#FUNCTION\n#DIM USER_N\nIF USER_N==0\nRETURNF 1\nELSE\nRETURNF 1/(USER_F(USER_N-1)+USER_N-1)\nENDIF\n", true},
		{"dynamic isolated", "@USER_F(USER_N)\n#FUNCTION\n#DIM DYNAMIC USER_N\nIF USER_N==0\nRETURNF 1\nELSE\nRETURNF 1/(USER_F(USER_N-1)+USER_N-1)\nENDIF\n", false},
		{"returns", "@USER_F(USER_N)\n#FUNCTION\n#DIM DYNAMIC USER_N\nIF USER_N==0\nRETURNF 1\nELSE\nRETURNF USER_F(USER_N-1)\nENDIF\n", false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_Z\nSKIPDISP 0\nUSER_Z=0\nPRINTV USER_F(3)\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n" + tc.body
				r := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(r, "ERA146", 7) == tc.fails {
					t.Fatalf("diagnostics = %+v", r.Diagnostics)
				}
			})
		}

	}
}

func TestTerminalDeepRecursiveCall(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, base string
			fails      bool
		}{
			{"zero", "1/USER_N", true},
			{"return", "1", false},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_Z\nSKIPDISP 0\nPRINTV USER_F(512)\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_N)\n#FUNCTION\n#DIM DYNAMIC USER_N\nIF USER_N==0\nRETURNF " + tc.base + "\nELSE\nRETURNF USER_F(USER_N-1)\nENDIF\n"
				r := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(r, "ERA146", 6) == tc.fails {
					t.Fatalf("diagnostics = %+v", r.Diagnostics)
				}
			})
		}
	}
}

func TestRecursiveReturnInvariantResolvesBranch(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, branches string
			invariant      bool
		}{
			{"same return", "IF USER_N==0\nRETURNF 7\nELSE\nRETURNF USER_F(USER_N-1)\nENDIF\n", true},
			{"different returns", "IF USER_N==0\nRETURNF 7\nELSEIF USER_N==1\nRETURNF 8\nELSE\nRETURNF USER_F(USER_N-1)\nENDIF\n", false},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_X\n#DIM USER_Z\nSKIPDISP 0\nUSER_Z=0\nUSER_X=RESULT\nIF USER_F(USER_X)!=7\nUSER_Z=0\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F(USER_N)\n#FUNCTION\n#DIM DYNAMIC USER_N\n" + tc.branches
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(result, "ERA200", 7) != tc.invariant || hasDiagnostic(result, "ERA146", 9) == tc.invariant {
					t.Fatalf("diagnostics = %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestRecursiveInvariantDoesNotProveCompletion(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\nSKIPDISP 0\nPRINTV USER_F(3)\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F(USER_N)\n#FUNCTION\n#DIM DYNAMIC USER_N\nIF USER_N==0\nRETURNF 7\nELSE\nRETURNF USER_F(USER_N)\nENDIF\n"
			result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			if !hasDiagnostic(result, "ERA146", 6) {
				t.Fatalf("completion inferred from return invariant: %+v", result.Diagnostics)
			}
		})
	}
}
