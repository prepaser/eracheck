package integration

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestOrdinaryFaultContinuation(t *testing.T) {
	const header = "@MAIN\n#DIM USER_Z\n#DIM USER_N\n#DIM USER_A,3\n#DIMS USER_S,3\nUSER_Z=0\n"
	for _, test := range []struct {
		name, body string
		first      string
		firstLine  int
		lastFails  bool
	}{
		{"output enabled", "SKIPDISP 0\nPRINTV 1/USER_Z\nSKIPDISP 0\n", "ERA146", 8, false},
		{"output unknown", "PRINTV 1/USER_Z\n", "ERA146", 7, false},
		{"recover display only", "PRINTV 1/USER_Z\nSKIPDISP 0\n", "ERA146", 7, true},
		{"RHS", "USER_A:0=1/USER_Z\n", "ERA146", 7, false},
		{"condition", "IF 1/USER_Z\nPRINTL body\nENDIF\nSKIPDISP 0\n", "ERA146", 7, false},
		{"string output", "SKIPDISP 0\nPRINTS TOSTR(1/USER_Z)\n", "ERA146", 8, false},
		{"formatted output", "SKIPDISP 0\nPRINTFORM {1/USER_Z}\n", "ERA146", 8, false},
		{"formatted output bypass", "IF RAND:2\nSKIPDISP 1\nENDIF\nPRINTFORM {1/USER_Z}\nSKIPDISP 0\n", "ERA146", 10, true},
		{"print operand mutation", "SKIPDISP 0\nUSER_Z=1\nPRINTV STRLENS(@\"{--USER_Z}\"),1/USER_Z\n", "ERA146", 9, false},
		{"GETBIT", "SKIPDISP 0\nUSER_N=64\nPRINTV GETBIT(1,USER_N)\n", "ERA178", 9, false},
		{"ARRAYREMOVE", "SKIPDISP 0\nUSER_N=4\nARRAYREMOVE USER_A,USER_N,1\n", "ERA156", 9, false},
		{"VARSET", "SKIPDISP 0\nUSER_N=4\nVARSET USER_A,1,0,USER_N\n", "ERA138", 9, false},
		{"literal copy", "ARRAYCOPY \"USER_A\",\"USER_S\"\n", "ERA156", 7, false},
		{"missing copy destination", "ARRAYCOPY TOSTR(1/USER_Z),\"USER_MISSING\"\n", "ERA156", 7, false},
		{"valid copy", "ARRAYCOPY \"USER_A\",\"FLAG\"\n", "", 0, true},
		{"copy name expression", "SKIPDISP 0\nARRAYCOPY TOSTR(1/USER_Z),\"USER_A\"\n", "ERA146", 8, false},
		{"copy literal name expression", "SKIPDISP 0\nARRAYCOPY TOSTR(1/0),\"USER_A\"\n", "ERA146", 8, false},
		{"VARSET fill", "SKIPDISP 0\nVARSET USER_A,1/USER_Z,0,3\n", "ERA146", 8, false},
		{"VARSET end", "SKIPDISP 0\nVARSET USER_A,0,0,1/USER_Z\n", "ERA146", 8, false},
		{"ARRAYREMOVE count", "SKIPDISP 0\nARRAYREMOVE USER_A,0,1/USER_Z\n", "ERA146", 8, false},
		{"ARRAYSHIFT fill", "SKIPDISP 0\nARRAYSHIFT USER_A,1,1/USER_Z,0,1\n", "ERA146", 8, false},
		{"ARRAYSHIFT skipped fill", "SKIPDISP 0\nARRAYSHIFT USER_A,0,1/USER_Z,0,1\n", "", 0, true},
		{"skipped output construction", "SKIPDISP 1\nPRINTV 1,1/0\nSKIPDISP 0\n", "ERA146", 8, false},
		{"skipped output runtime", "SKIPDISP 1\nPRINTV 1,1/USER_Z\nSKIPDISP 0\n", "", 0, true},
		{"SQRT", "SKIPDISP 0\nUSER_N=-1\nPRINTV SQRT(USER_N)\n", "ERA178", 9, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := header + test.body + "USER_N=0\nPRINTV 1/USER_N\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA146", 8+strings.Count(test.body, "\n")); got != test.lastFails {
				t.Fatalf("continuation division = %v, want %v: %+v", got, test.lastFails, result.Diagnostics)
			}
			if test.first != "" && !hasDiagnostic(result, test.first, test.firstLine) {
				t.Fatalf("missing statement failure: %+v", result.Diagnostics)
			}
			if test.first != "" && test.first != "ERA146" && hasDiagnostic(result, "ERA146", test.firstLine) {
				t.Fatalf("unexpected divisor diagnostic after statement failure: %+v", result.Diagnostics)
			}
		})
	}
}

func TestDynamicTerminalCallRefinesSecondTarget(t *testing.T) {
	source := `@MAIN
#DIMS USER_A
#DIMS USER_B
#DIM USER_Z
USER_A '= "USER_STOP"
USER_B '= "USER_STOP"
IF RAND:2
CALLFORM %USER_A%
USER_B '= "USER_OK"
ENDIF
CALLFORM %USER_B%
USER_Z=0
PRINTV 1/USER_Z
RETURN
@USER_STOP
THROW stop
@USER_OK
RETURN
`
	for _, engine := range []string{"common", "emuera-1824", "emuera-em"} {
		for _, operation := range []string{"CALLFORM", "TRYCALLFORM"} {
			for _, target := range []string{"USER_STOP", "USER_OK"} {
				t.Run(engine+"/"+operation+"/"+target, func(t *testing.T) {
					program := strings.Replace(source, "CALLFORM %USER_A%", operation+" %USER_A%", 1)
					program = strings.Replace(program, `USER_B '= "USER_STOP"`, `USER_B '= "`+target+`"`, 1)
					result := analyzeSource(t, program, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
					if hasDiagnostic(result, "ERA146", 13) != (target == "USER_OK") {
						t.Fatalf("incorrect continuation after %s: %+v", target, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestOptionalCallActualDependsOnLookup(t *testing.T) {
	const header = "@MAIN\n#DIM USER_Z\n#DIMS USER_TARGET\nUSER_Z=0\nUSER_TARGET '= \"USER_MISSING\"\nSKIPDISP 0\n"
	for _, test := range []struct {
		name, command     string
		actual, following bool
	}{
		{"static missing", "TRYCALL USER_MISSING,++USER_Z", false, true},
		{"static missing divide", "TRYCALL USER_MISSING,1/USER_Z", false, true},
		{"static present", "TRYCALL USER_F,++USER_Z", false, false},
		{"literal FORM missing", "TRYCALLFORM USER_MISSING,1/USER_Z", false, true},
		{"tracked FORM missing", "TRYCALLFORM %USER_TARGET%,1/USER_Z", false, true},
		{"literal FORM present", "TRYCALLFORM USER_F,1/USER_Z", true, false},
		{"tracked FORM present", "TRYCALLFORM %USER_TARGET%,1/USER_Z", true, false},
		{"tracked FORM mutation skipped", "TRYCALLFORM %USER_TARGET%,++USER_Z", false, true},
		{"FORM target value", "TRYCALLFORM USER_{1/0,2}", true, false},
		{"FORM target width", "TRYCALLFORM USER_{RESULT,1/0}", true, false},
		{"FORM literal actual", "TRYCALLFORM USER_MISSING,1/0", true, false},
		{"literal actual", "TRYCALL USER_MISSING,1/0", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := header + test.command + "\nPRINTV 1/USER_Z\nRETURN\n@USER_F(ARG)\nRETURN\n"
			if test.name == "tracked FORM present" {
				source = strings.Replace(source, "\"USER_MISSING\"", "\"USER_F\"", 1)
			}
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if hasDiagnostic(result, "ERA146", 7) != test.actual || hasDiagnostic(result, "ERA146", 8) != test.following {
				t.Fatalf("%+v", result.Diagnostics)
			}
		})
	}
}

func TestOptionalFormTargetMustBeKnownAbsent(t *testing.T) {
	for _, test := range []struct {
		name, world, target, command string
		want                         bool
	}{
		{"present", "closed", "USER_F", "TRYCALLFORM %USER_TARGET%,++USER_Z", false},
		{"open world", "open", "USER_MISSING", "TRYCALLFORM %USER_TARGET%,++USER_Z", false},
		{"mutating target", "closed", "USER_MISSING", "TRYCALLFORM %TOSTR(++USER_Z)%,1/USER_Z", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\n#DIMS USER_TARGET\nUSER_Z=0\nUSER_TARGET '= \"" + test.target + "\"\nSKIPDISP 0\n" + test.command + "\nPRINTV 1/USER_Z\nRETURN\n@USER_F(ARG)\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: test.world, AnalysisLevel: "full"})
			if hasDiagnostic(result, "ERA146", 8) != test.want {
				t.Fatalf("%+v", result.Diagnostics)
			}
		})
	}
}

func TestAssertEvaluatesTrackedDivisorInDebugMode(t *testing.T) {
	const source = "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 1\nASSERT 1/USER_Z\nRETURN\n"
	for _, debug := range []bool{false, true} {
		result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full", Debug: debug})
		if hasDiagnostic(result, "ERA146", 5) != debug {
			t.Fatalf("debug=%t: %+v", debug, result.Diagnostics)
		}
	}
}

func TestAssertZeroStopsInDebugMode(t *testing.T) {
	const source = "@MAIN\n#DIM USER_Z\n#DIM USER_L\nSKIPDISP 0\nUSER_Z=0\nASSERT USER_Z\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
	for _, debug := range []bool{false, true} {
		result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full", Debug: debug})
		if hasDiagnostic(result, "ERA156", 6) != debug || hasDiagnostic(result, "ERA146", 8) == debug {
			t.Fatalf("debug=%t: %+v", debug, result.Diagnostics)
		}
	}
}
