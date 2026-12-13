package integration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCompoundDivisionFirstFailure(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, operator := range []string{"/=", "%="} {
			for _, test := range []struct {
				name, setup, target, divisor, first string
				tail                                bool
			}{
				{"wrapped zero", "USER_I=4\nUSER_Z=1", "USER_A:USER_I", "(--USER_Z)+0", "ERA146", false},
				{"short-circuited zero", "USER_I=4\nUSER_Z=1", "USER_A:USER_I", "0 && --USER_Z", "ERA146", false},
				{"conditional zero", "USER_I=4\nUSER_Z=1", "USER_A:USER_I", "1 ? --USER_Z # 1", "ERA146", false},
				{"postfix zero", "USER_I=4\nUSER_Z=0", "USER_A:USER_I", "USER_Z++", "ERA146", false},
				{"nested divisor before decrement", "USER_I=4\nUSER_Z=1", "USER_A:USER_I", "(--USER_Z)/(USER_Z+1)", "ERA146", false},
				{"read after decrement", "USER_I=4\nUSER_Z=1", "USER_A:USER_I", "(--USER_Z)+USER_Z", "ERA146", false},
				{"rhs fails after decrement", "USER_I=4\nUSER_Z=1", "USER_A:USER_I", "(--USER_Z)+1/USER_Z", "ERA146", false},
				{"decrement removes rhs failure", "USER_I=4\nUSER_Z=0", "USER_A:USER_I", "(--USER_Z)+1/USER_Z", "ERA138", false},
				{"nonzero before bounds", "USER_I=4\nUSER_Z=2", "USER_A:USER_I", "(--USER_Z)+0", "ERA138", false},
				{"rhs fixes selector", "USER_I=4", "USER_A:USER_I", "--USER_I", "", true},
				{"rhs invalidates selector", "USER_I=3", "USER_A:USER_I", "++USER_I", "ERA138", false},
				{"write reevaluates selector", "USER_I=2", "USER_A:(++USER_I)", "1", "ERA138", false},
				{"read and write complete", "USER_I=1", "USER_A:(++USER_I)", "1", "", true},
				{"literal selector rejected in construction", "USER_Z=1", "USER_A:4", "(--USER_Z)+0", "ERA138", false},
				{"rhs construction zero", "USER_I=4", "USER_A:USER_I", "1/0", "ERA146", false},
				{"selector construction zero", "USER_Z=1", "USER_A:(1/0)", "0", "ERA146", false},
				{"rhs construction overflow", "USER_I=4", "USER_A:USER_I", "(-9223372036854775807-1)/-1", "ERA156", false},
				{"completed valid selector", "USER_I=0\nUSER_Z=2", "USER_A:USER_I", "(--USER_Z)+0", "", true},
				{"unknown divisor", "USER_I=4", "USER_A:USER_I", "RAND(2)", "", true},
				{"tracked overflow", "USER_I=-9223372036854775807-1\nUSER_Z=-1", "USER_I", "USER_Z", "ERA156", false},
			} {
				t.Run(fmt.Sprintf("%s/%s/%s", engine, operator, test.name), func(t *testing.T) {
					prefix := "@MAIN\n#DIM USER_A,4\n#DIM USER_I\n#DIM USER_Z\n#DIM USER_L\nSKIPDISP 0\n" + test.setup + "\n"
					line := 1 + strings.Count(prefix, "\n")
					source := prefix + test.target + operator + test.divisor + "\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
					result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
					for _, code := range []string{"ERA138", "ERA146", "ERA156"} {
						if got, want := hasDiagnostic(result, code, line), test.first == code; got != want {
							t.Fatalf("%s at statement = %t, want %t: %+v", code, got, want, result.Diagnostics)
						}
					}
					if got := hasDiagnostic(result, "ERA146", line+2); test.name != "unknown divisor" && got != test.tail {
						t.Fatalf("tail = %t, want %t: %+v", got, test.tail, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestCompoundDivisionSelectorEvaluationOrder(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, operator := range []string{"/=", "%="} {
			for _, test := range []struct {
				name, first, second, divisor, want string
			}{
				{"later selector before bounds", "4", "0", "1", "ERA146"},
				{"in-bounds selector before division", "0", "0", "1", "ERA146"},
				{"bounds after completed selectors", "4", "1", "1", "ERA138"},
				{"zero divisor before selectors", "4", "0", "0", "ERA146"},
			} {
				t.Run(fmt.Sprintf("%s/%s/%s", engine, operator, test.name), func(t *testing.T) {
					source := "@MAIN\n#DIM USER_A,4,4\n#DIM USER_I\n#DIM USER_Z\n#DIM USER_D\n#DIM USER_L\n" +
						"USER_I=" + test.first + "\nUSER_Z=" + test.second + "\nUSER_D=" + test.divisor +
						"\nSKIPDISP 0\nUSER_A:USER_I:(1/USER_Z)" + operator + "USER_D\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
					result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
					for _, code := range []string{"ERA138", "ERA146"} {
						if got, want := hasDiagnostic(result, code, 11), test.want == code; got != want {
							t.Fatalf("%s at statement = %t, want %t: %+v", code, got, want, result.Diagnostics)
						}
					}
					if hasDiagnostic(result, "ERA146", 13) {
						t.Fatalf("unreachable tail reported: %+v", result.Diagnostics)
					}
				})
			}
		}
	}
}
