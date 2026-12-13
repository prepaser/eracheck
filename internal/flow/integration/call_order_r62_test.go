package integration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCallArgumentAdmissionAndContinuation(t *testing.T) {
	const header = "@MAIN\n#DIM USER_Z\n#DIM USER_L\nUSER_Z=0\nSKIPDISP 0\n"
	tests := []struct {
		name, command, callee string
		wantError             string
		first, last           bool
	}{
		{"too many", "CALL USER_F,1/USER_Z,2", "@USER_F(ARG)\nRETURN\n", "ERA139", false, false},
		{"admitted", "CALL USER_F,1/USER_Z", "@USER_F(ARG)\nRETURN\n", "", true, false},
		{"wrong type", "CALL USER_F,TOSTR(1/USER_Z)", "@USER_F(ARG)\nRETURN\n", "ERA154", false, false},
		{"first unknown", "CALL USER_F,RAND:2,1/USER_Z", "@USER_F(ARG,ARG:1)\nRETURN\n", "", true, false},
		{"first literal", "CALL USER_F,1,1/USER_Z", "@USER_F(ARG,ARG:1)\nRETURN\n", "", true, false},
		{"literal divide", "CALL USER_F,1/0,2", "@USER_F(ARG)\nRETURN\n", "ERA139", true, false},
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range tests {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				source := header + test.command + "\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n" + test.callee
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(result, "ERA146", 6) != test.first || hasDiagnostic(result, "ERA146", 8) != test.last ||
					test.wantError != "" && !hasDiagnostic(result, test.wantError, 6) {
					t.Fatalf("diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestOptionalMethodSkipsWrongKindActual(t *testing.T) {
	for _, form := range []bool{false, true} {
		for _, method := range []bool{false, true} {
			t.Run(fmt.Sprintf("form=%t/method=%t", form, method), func(t *testing.T) {
				command := "TRYCALLF USER_F,1/USER_Z"
				if form {
					command = "TRYCALLFORMF USER_F,1/USER_Z"
				}
				directive := ""
				if method {
					directive = "#FUNCTION\n"
				}
				source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\n" + command + "\nPRINTV 1/USER_Z\nRETURN\n@USER_F(ARG)\n" + directive + "RETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(result, "ERA146", 5) != method || hasDiagnostic(result, "ERA146", 6) == method {
					t.Fatalf("diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestBracketedCallConstructionOrder(t *testing.T) {
	for _, command := range []string{"CALL", "CALLFORM", "TRYCALLFORM"} {
		for _, test := range []struct {
			name, subname, actual string
			first, last           bool
		}{
			{"subname fails", "1/0", "1", true, false},
			{"subname unevaluated", "1/USER_Z", "1", false, true},
			{"actual fails on construction", "USER_Z", "1/0", true, false},
			{"actual fails at runtime", "1", "1/USER_Z", true, false},
			{"both valid", "USER_Z", "1", false, true},
		} {
			t.Run(command+"/"+strings.ReplaceAll(test.name, " ", "_"), func(t *testing.T) {
				source := "@MAIN\n#DIM USER_Z\n#DIM USER_L\nUSER_Z=0\nSKIPDISP 0\n" +
					command + " USER_F[" + test.subname + "](" + test.actual + ")\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n@USER_F(ARG)\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(result, "ERA146", 6) != test.first || hasDiagnostic(result, "ERA146", 8) != test.last {
					t.Fatalf("diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestOptionalCatchAndJumpActualsFollowLookup(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, command := range []string{"TRYCCALL", "TRYCCALLFORM", "TRYJUMP", "TRYJUMPFORM", "TRYCJUMP", "TRYCJUMPFORM"} {
			for _, present := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/present=%t", engine, command, present), func(t *testing.T) {
					target := "USER_MISSING"
					if present {
						target = "USER_F"
					}
					middle := ""
					if strings.Contains(command, "TRYCCALL") || strings.Contains(command, "TRYCJUMP") {
						middle = "CATCH\nENDCATCH\n"
					}
					source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\n" +
						command + " " + target + ",1/USER_Z\n" + middle + "PRINTV 1/USER_Z\nRETURN\n@USER_F(ARG)\nRETURN\n"
					last := 6 + strings.Count(middle, "\n")
					result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
					if hasDiagnostic(result, "ERA146", 5) != present || hasDiagnostic(result, "ERA146", last) == present {
						t.Fatalf("diagnostics: %+v", result.Diagnostics)
					}
				})
			}
		}
	}
}
