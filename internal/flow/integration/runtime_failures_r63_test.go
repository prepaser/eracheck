package integration

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRuntimeOperationFirstFailure(t *testing.T) {
	for _, tc := range []struct {
		name, commands, code string
		debug                bool
	}{
		{"nested domain", "SKIPDISP 0\nUSER_N=-1\nPRINTV 1+SQRT(USER_N)", "ERA178", false},
		{"assignment domain", "SKIPDISP 0\nUSER_N=-1\nUSER_D=SQRT(USER_N)", "ERA178", false},
		{"mutation before domain", "SKIPDISP 0\nUSER_N=0\nPRINTV (--USER_N)+SQRT(USER_N)", "ERA178", false},
		{"mutation in domain argument", "SKIPDISP 0\nUSER_N=0\nPRINTV SQRT(--USER_N)", "ERA178", false},
		{"assignment mutation before domain", "SKIPDISP 0\nUSER_N=0\nUSER_D=(--USER_N)+SQRT(USER_N)", "ERA178", false},
		{"formatted mutation before domain", "SKIPDISP 0\nUSER_N=0\nPRINTFORM {(--USER_N)+SQRT(USER_N)}", "ERA178", false},
		{"mutation in preceding output operand", "SKIPDISP 0\nUSER_N=0\nPRINTV --USER_N,SQRT(USER_N)", "ERA178", false},
		{"mutation in preceding formatted field", "SKIPDISP 0\nUSER_N=0\nPRINTFORM {--USER_N}{SQRT(USER_N)}", "ERA178", false},
		{"mutation completes in domain", "SKIPDISP 0\nUSER_N=1\nPRINTV (--USER_N)+SQRT(USER_N)", "", false},
		{"mutation removes domain failure", "SKIPDISP 0\nUSER_N=-1\nPRINTV (++USER_N)+SQRT(USER_N)", "", false},
		{"decimal domain before later divisor", "SKIPDISP 0\nUSER_N=0\nUSER_D=0\nPRINTV SQRT(--USER_N)+1/USER_D", "ERA178", false},
		{"divisor before domain", "SKIPDISP 0\nUSER_N=0\nUSER_D=0\nPRINTV SQRT(--USER_N)/USER_D", "ERA146", false},
		{"skipped mutating domain", "SKIPDISP 1\nUSER_N=0\nPRINTV (--USER_N)+SQRT(USER_N)", "", false},
		{"inactive domain", "SKIPDISP 0\nUSER_N=-1\nPRINTV 0 && SQRT(USER_N)", "", false},
		{"skipped tracked domain", "SKIPDISP 1\nUSER_N=-1\nPRINTV SQRT(USER_N)", "", false},
		{"skipped folded domain", "SKIPDISP 1\nUSER_N=-1\nPRINTV SQRT(-1)", "ERA178", false},
		{"skipped rejected method", "SKIPDISP 1\nUSER_N=1\nPRINTS STRLENS(1)", "ERA178", false},
		{"tracked division overflow", "SKIPDISP 0\nUSER_N=-9223372036854775807-1\nUSER_D=-1\nPRINTV USER_N/USER_D", "ERA156", false},
		{"tracked remainder overflow", "SKIPDISP 0\nUSER_N=-9223372036854775807-1\nUSER_D=-1\nPRINTV USER_N%USER_D", "ERA156", false},
		{"valid negative divisor", "SKIPDISP 0\nUSER_N=-9223372036854775807-1\nUSER_D=-2\nPRINTV USER_N/USER_D", "", false},
		{"literal division overflow", "SKIPDISP 1\nUSER_N=0\nPRINTV (-9223372036854775807-1)/-1", "ERA156", false},
		{"power overflow", "SKIPDISP 0\nUSER_N=65\nPOWER USER_D,2,USER_N", "ERA156", false},
		{"power increment overflow", "SKIPDISP 0\nUSER_N=64\nPOWER USER_D,2,++USER_N", "ERA156", false},
		{"power uses updated exponent", "SKIPDISP 0\nUSER_N=62\nPOWER USER_D,(++USER_N)-61,USER_N", "ERA156", false},
		{"power increment completes", "SKIPDISP 0\nUSER_N=61\nPOWER USER_D,2,++USER_N", "", false},
		{"power valid", "SKIPDISP 0\nUSER_N=2\nPOWER USER_D,2,USER_N", "", false},
		{"power operand", "SKIPDISP 0\nUSER_N=0\nPOWER USER_D,1/USER_N,2", "ERA146", false},
		{"debug assertion", "SKIPDISP 0\nUSER_N=1\nASSERT --USER_N", "ERA156", true},
		{"disabled assertion", "SKIPDISP 0\nUSER_N=1\nASSERT --USER_N", "", false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_N\n#DIM USER_D\n#DIM USER_Z\n" + tc.commands + "\nUSER_Z=0\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n"
				line := 5 + strings.Count(tc.commands, "\n")
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Debug: tc.debug})
				if hasDiagnostic(result, "ERA146", line+3) != (tc.code == "") || tc.code != "" && !hasDiagnostic(result, tc.code, line) {
					t.Fatalf("diagnostics: %+v", result.Diagnostics)
				}
				if tc.code == "ERA178" && hasDiagnostic(result, "ERA146", line) || tc.code == "ERA146" && hasDiagnostic(result, "ERA178", line) ||
					tc.code == "" && hasDiagnostic(result, "ERA178", line) {
					t.Fatalf("extra diagnostic: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestPowerConstructionPrecedesEvaluation(t *testing.T) {
	for _, tc := range []struct{ args, code string }{
		{"USER_A:4,2,65", "ERA138"},
		{"USER_A:4,1/0,2", "ERA138"},
		{"USER_A:4,1/USER_N,2", "ERA138"},
		{"USER_C,1/0,2", "ERA146"},
		{"USER_C,1/USER_N,2", "ERA156"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+tc.args, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_N\n#DIM USER_A,4\n#DIM CONST USER_C = 1\nSKIPDISP 0\nUSER_N=0\nPOWER " + tc.args + "\nPRINTV 1/USER_N\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if len(result.Diagnostics) != 1 || !hasDiagnostic(result, tc.code, 7) {
					t.Fatalf("diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}
