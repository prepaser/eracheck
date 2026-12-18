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

func TestOptionalFormTargetPreservesFactsAfterSafeLookup(t *testing.T) {
	for _, test := range []struct {
		name, setup, target string
		following           bool
	}{
		{"zero element", `USER_TARGET:0 '= "USER_MISSING"`, `%USER_TARGET:0%`, true},
		{"zero alias", `USER_TARGET '= "USER_MISSING"`, `%USER_TARGET:0%`, true},
		{"second element", `USER_TARGET:1 '= "USER_MISSING"`, `%USER_TARGET:1%`, true},
		{"computed index", `USER_TARGET:1 '= "USER_MISSING"`, `%USER_TARGET:(1+0)%`, true},
		{"local system slot", `LOCALS:0 '= "USER_MISSING"`, `%LOCALS:0%`, true},
		{"qualified system slot", `LOCALS@OTHER:0 '= "USER_MISSING"`, `%LOCALS@OTHER:0%`, true},
		{"qualified scalar alias", `LOCALS@OTHER:0 '= "USER_MISSING"`, `%LOCALS@OTHER%`, true},
		{"numeric interpolation", `USER_ID=1`, `USER_MISSING_{USER_ID}`, true},
		{"literal suffix", `USER_TARGET '= "USER"`, `%USER_TARGET%_MISSING`, true},
		{"mutating index", `USER_TARGET:0 '= "USER_MISSING"`, `%USER_TARGET:(++USER_ID)%`, false},
		{"target mutation", `USER_TARGET '= "USER_MISSING"`, `%TOSTR(++USER_Z)%`, false},
		{"invalid index", `USER_TARGET:0 '= "USER_MISSING"`, `%USER_TARGET:2%`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\n#DIM USER_ID\n#DIMS USER_TARGET,2\nUSER_Z=0\n" + test.setup + "\nTRYCALLFORM " + test.target + ",1/USER_Z\nPRINTV 1/USER_Z\nRETURN\n@OTHER\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA146", 8); got != test.following {
				t.Fatalf("following division = %t, want %t: %+v", got, test.following, result.Diagnostics)
			}
		})
	}
}

func TestPresentOptionalFormTargetEvaluatesActuals(t *testing.T) {
	for _, target := range []string{`%USER_TARGET%`, `%USER_TARGET:0%`, `%USER_TARGET:1%`, `USER_{USER_ID}`} {
		source := "@MAIN\n#DIM USER_Z\n#DIM USER_ID\n#DIMS USER_TARGET,2\nUSER_Z=0\nUSER_ID=1\nUSER_TARGET '= \"USER_F\"\nUSER_TARGET:1 '= \"USER_F\"\nTRYCALLFORM " + target + ",1/USER_Z\nPRINTV 1/USER_Z\nRETURN\n@USER_F(ARG)\nRETURN\n@USER_1(ARG)\nRETURN\n"
		result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
		if !hasDiagnostic(result, "ERA146", 9) || hasDiagnostic(result, "ERA146", 10) {
			t.Errorf("%s: %+v", target, result.Diagnostics)
		}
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

func TestOptionalCallArgumentsRequirePresentTarget(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, world := range []string{"open", "closed"} {
			for _, command := range []string{"TRYCALLFORM", "TRYJUMPFORM", "TRYCCALLFORM", "TRYCJUMPFORM"} {
				for _, target := range []string{`\@ARG?USER_MISSING#USER_F\@`, "USER_{ARG}"} {
					source := "@MAIN(ARG)\n#DIM USER_Z\nUSER_Z=0\n" + command + " " + target + ",1/USER_Z\n"
					if strings.HasPrefix(command, "TRYC") {
						source += "PRINTL success\nCATCH\nPRINTL missing\nENDCATCH\n"
					}
					source += "RETURN\n@USER_F(ARG)\nRETURN\n"
					result := analyzeSource(t, source, model.Config{Engine: engine, World: world, AnalysisLevel: "full"})
					if hasDiagnostic(result, "ERA146", 4) {
						t.Errorf("%s %s %s %s: %+v", engine, world, command, target, result.Diagnostics)
					}
				}
			}
		}
	}
}

func TestOptionalFormCatchSkipsSuccessWhenTargetAbsent(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		source := "@MAIN\n#DIM USER_Z\n#DIMS USER_S\nUSER_Z=0\nUSER_S '= \"MISSING\"\nTRYCCALLFORM %USER_S%,1/USER_Z\nPRINTV 1/USER_Z\nCATCH\nPRINTV 1/USER_Z\nENDCATCH\nRETURN\n"
		result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
		if hasDiagnostic(result, "ERA146", 7) || !hasDiagnostic(result, "ERA146", 9) || !hasDiagnostic(result, "ERA202", 6) {
			t.Fatalf("%s: %+v", engine, result.Diagnostics)
		}
	}
}

func TestConditionalFormTargetEvaluationOrder(t *testing.T) {
	for _, tc := range []struct {
		target string
		fault  int
	}{
		{`\@1?MISSING#{1/USER_Z}\@`, 5},
		{`\@0?{1/USER_Z}#KNOWN\@`, 5},
		{`\@1?{1/USER_Z}#MISSING\@`, 4},
		{`\@ARG?MISSING#{1/USER_Z}\@`, 0},
		{`\@1?MISSING#{1/0}\@`, 4},
	} {
		source := "@MAIN(ARG)\n#DIM USER_Z\nUSER_Z=0\nTRYCALLFORM " + tc.target + ",1\nPRINTV 1/USER_Z\nRETURN\n@KNOWN(ARG)\nRETURN\n"
		result := analyzeSource(t, source, model.Config{World: "closed", AnalysisLevel: "full"})
		for _, line := range []int{4, 5} {
			if hasDiagnostic(result, "ERA146", line) != (tc.fault == line) {
				t.Errorf("%s: %+v", tc.target, result.Diagnostics)
			}
		}
	}
}

func TestKnownConditionalFormTargetEvaluatesSelectedCall(t *testing.T) {
	for _, command := range []string{"CALLFORM", "TRYCALLFORM", "JUMPFORM", "TRYJUMPFORM"} {
		for _, tc := range []struct {
			condition string
			division  bool
		}{{"1", true}, {"0", false}, {"ARG", false}} {
			source := "@MAIN(ARG)\n#DIM USER_N\n#DIM USER_Z\nUSER_N=" + tc.condition + "\nUSER_Z=0\n" +
				command + " \\@USER_N?USER_F#MISSING\\@,1/USER_Z\nRETURN\n@USER_F(ARG)\nRETURN\n"
			result := analyzeSource(t, source, model.Config{World: "closed", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA146", 6); got != tc.division {
				t.Errorf("%s %s: division=%v, want %v: %+v", command, tc.condition, got, tc.division, result.Diagnostics)
			}
		}
	}
}

func TestFormSelectorEvidenceSurvivesTargetFolding(t *testing.T) {
	for _, target := range []string{`\@USER_N?MISSING#MISSING\@`, `\@USER_N?MISS#BAD\@\@USER_N?ING#OTHER\@`} {
		src := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_N=1\nUSER_Z=0\nTRYCALLFORM " + target + ",USER_Z++\nPRINTV 1/USER_Z\nRETURN\n"
		result := analyzeSource(t, src, model.Config{World: "closed", AnalysisLevel: "full"})
		if !hasDiagnostic(result, "ERA202", 6) || !hasDiagnostic(result, "ERA146", 7) {
			t.Errorf("%s: %+v", target, result.Diagnostics)
		}
	}
}

func TestFormTargetRuntimeFailure(t *testing.T) {
	for _, command := range []string{"CALLFORM", "JUMPFORM", "TRYCALLFORM", "TRYJUMPFORM", "TRYCCALLFORM", "TRYCJUMPFORM"} {
		for _, target := range []struct {
			source string
			fault  bool
		}{
			{`F_{1/USER_Z}`, true},
			{`\@1/USER_Z?F_1#F_1\@`, true},
			{`\@USER_Z?F_1#F_{1/USER_Z}\@`, true},
			{`\@USER_Z?F_{1/USER_Z}#F_1\@`, false},
			{`\@1/USER_Z?F_1#F_1\@,1/USER_Z,1`, true},
		} {
			for _, world := range []string{"open", "closed"} {
				for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
					source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\n" + command + " " + target.source + "\n"
					if command == "TRYCCALLFORM" || command == "TRYCJUMPFORM" {
						source += "CATCH\nENDCATCH\n"
					}
					source += "RETURN\n@F_1\nRETURN\n"
					result := analyzeSource(t, source, model.Config{Engine: engine, World: world, AnalysisLevel: "full"})
					if hasDiagnostic(result, "ERA146", 4) != target.fault {
						t.Errorf("%s %s %s %s: %+v", engine, world, command, target.source, result.Diagnostics)
					}
				}
			}
		}
	}
}

func TestOptionalConditionalFormCallPreservesFailurePath(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, command := range []string{"TRYCALLFORM", "TRYJUMPFORM", "TRYCCALLFORM", "TRYCJUMPFORM"} {
			for _, present := range []bool{false, true} {
				choice := `\@1?USER_MISSING#USER_F\@`
				if present {
					choice = `\@0?USER_MISSING#USER_F\@`
				}
				source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\n" + command + " " + choice + ",1/USER_Z\n"
				paired := command == "TRYCCALLFORM" || command == "TRYCJUMPFORM"
				if paired {
					source += "PRINTV 1/USER_Z\nCATCH\nPRINTV 1/USER_Z\nENDCATCH\n"
				} else {
					source += "PRINTV 1/USER_Z\n"
				}
				source += "RETURN\n@USER_F(ARG)\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if hasDiagnostic(result, "ERA146", 4) != present {
					t.Errorf("%s %s present=%v: %+v", engine, command, present, result.Diagnostics)
				}
				if !present {
					line := 5
					if paired {
						line = 7
					}
					if !hasDiagnostic(result, "ERA146", line) || !hasDiagnostic(result, "ERA202", 4) || paired && hasDiagnostic(result, "ERA146", 5) {
						t.Errorf("%s %s missing: %+v", engine, command, result.Diagnostics)
					}
				}
			}
		}
	}
}

func TestOptionalStaticCallInOpenWorld(t *testing.T) {
	for _, command := range []string{"TRYCALL", "TRYJUMP", "TRYCCALL", "TRYCJUMP"} {
		source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\n" + command + " USER_UNKNOWN,1/USER_Z\n"
		if command == "TRYCCALL" || command == "TRYCJUMP" {
			source += "PRINTL success\nCATCH\nPRINTL missing\nENDCATCH\n"
		}
		source += "RETURN\n"
		result := analyzeSource(t, source, model.Config{Engine: "common", World: "open", AnalysisLevel: "full"})
		if hasDiagnostic(result, "ERA146", 4) {
			t.Errorf("%s: %+v", command, result.Diagnostics)
		}
	}
}

func TestRequiredCallChecksTargetBeforeRuntimeArguments(t *testing.T) {
	for _, command := range []string{"CALL", "CALLFORM", "JUMP", "JUMPFORM"} {
		for _, tc := range []struct {
			target, divisor   string
			missing, division bool
		}{
			{"MISSING", "USER_Z", true, false},
			{"MISSING", "0", true, true},
			{"USER_F", "USER_Z", false, true},
		} {
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\n" + command + " " + tc.target + ",1/" + tc.divisor + "\nRETURN\n@USER_F(ARG)\nRETURN\n"
			result := analyzeSource(t, source, model.Config{World: "closed", AnalysisLevel: "full"})
			if hasDiagnostic(result, "ERA100", 4) != tc.missing || hasDiagnostic(result, "ERA146", 4) != tc.division {
				t.Errorf("%s %s 1/%s: %+v", command, tc.target, tc.divisor, result.Diagnostics)
			}
		}
	}
}

func TestCallActualOrderAndSyntax(t *testing.T) {
	for _, command := range []string{"CALL", "TRYCALL", "CALLFORM", "TRYCALLFORM"} {
		for _, actual := range []string{",1/0", "(1/0)"} {
			for _, level := range []string{"light", "medium", "heavy", "full"} {
				source := "@MAIN\n" + command + " MISSING" + actual + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{World: "closed", AnalysisLevel: level})
				if countResultDiagnostics(result, "ERA146") != 1 {
					t.Errorf("%s %s%s: %+v", level, command, actual, result.Diagnostics)
				}
			}
		}
	}
	for _, command := range []string{"CALL", "TRYCALL", "CALLFORM", "TRYCALLFORM", "JUMP", "JUMPFORM"} {
		for _, argument := range []string{",1/USER_Z", "(1/USER_Z)"} {
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\n" + command + " USER_F" + argument + "\nRETURN\n@USER_F(ARG)\nRETURN\n"
			for _, level := range []string{"medium", "heavy", "full"} {
				result := analyzeSource(t, source, model.Config{World: "closed", AnalysisLevel: level})
				if !hasDiagnostic(result, "ERA146", 4) {
					t.Errorf("%s %s%s: %+v", level, command, argument, result.Diagnostics)
				}
			}
		}
	}
	for _, command := range []string{"JUMPFORM", "TRYJUMPFORM", "TRYCJUMPFORM"} {
		for _, argument := range []string{",ABS(1/USER_Z)", "(ABS(1/USER_Z))"} {
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\n" + command + " %\"USER_F\"%" + argument + "\nRETURN\n"
			if command == "TRYCJUMPFORM" {
				source += "CATCH\nENDCATCH\n"
			}
			source += "@USER_F(ARG)\nRETURN\n"
			for _, level := range []string{"medium", "heavy", "full"} {
				result := analyzeSource(t, source, model.Config{World: "closed", AnalysisLevel: level})
				if !hasDiagnostic(result, "ERA146", 4) {
					t.Errorf("%s %s%s: %+v", level, command, argument, result.Diagnostics)
				}
			}
		}
	}
	for _, command := range []string{"CALL", "TRYCALL", "CALLFORM", "TRYCALLFORM"} {
		source := "@MAIN\n#DIM USER_Z\n#DIM USER_A,2\n#DIM USER_J\nUSER_Z=0\nUSER_J=3\n" + command + " USER_F,USER_A:USER_J,1/USER_Z\nPRINTV 1/USER_Z\nRETURN\n@USER_F(ARG,ARG:1)\nRETURN\n"
		result := analyzeSource(t, source, model.Config{World: "closed", AnalysisLevel: "full"})
		if !hasDiagnostic(result, "ERA138", 7) || hasDiagnostic(result, "ERA146", 7) || hasDiagnostic(result, "ERA146", 8) {
			t.Errorf("%s: %+v", command, result.Diagnostics)
		}
	}
}

func TestCallArrayFaultWithMixedParameterRoles(t *testing.T) {
	const prefix = "@MAIN\n#DIM USER_Z\n#DIM USER_I\n#DIM USER_A,2\n#DIM USER_B,3\nUSER_Z=0\nUSER_I=3\n"
	for _, command := range []string{"CALL", "CALLFORM"} {
		for _, tc := range []struct{ params, actuals, code string }{
			{"ARG,USER_R", "USER_A:USER_I,USER_B", "ERA138"},
			{"USER_R,ARG", "USER_B,USER_A:USER_I", "ERA138"},
			{"USER_R", "USER_B,USER_A:USER_I", "ERA139"},
		} {
			src := prefix + command + " USER_F," + tc.actuals + "\nPRINTV 1/USER_Z\nRETURN\n@USER_F(" + tc.params + ")\n#DIM REF USER_R,0\nRETURN\n"
			result := analyzeSource(t, src, model.Config{World: "closed", AnalysisLevel: "full"})
			if !hasDiagnostic(result, tc.code, 8) || (tc.code == "ERA139" && hasDiagnostic(result, "ERA138", 8)) || hasDiagnostic(result, "ERA146", 9) {
				t.Errorf("%s %s %s: %+v", command, tc.params, tc.actuals, result.Diagnostics)
			}
		}
	}
}
