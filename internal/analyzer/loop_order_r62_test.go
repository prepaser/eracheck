package analyzer

import (
	"strings"
	"testing"
)

func TestCaseEvaluatesReachedOperands(t *testing.T) {
	for _, test := range []struct {
		name, setup, selection, clause, failed string
	}{
		{"tracked selection", "USER_Z=0\nUSER_S=0", "USER_S", "0 TO 1/USER_Z", "CASE 0 TO 1/USER_Z"},
		{"tracked lower", "USER_Z=0\nUSER_S=0", "0", "USER_S TO 1/USER_Z", "CASE USER_S TO 1/USER_Z"},
		{"tracked previous clause", "USER_Z=0\nUSER_S=1", "0", "USER_S,1/USER_Z", "CASE USER_S,1/USER_Z"},
		{"mutating lower", "USER_Z=1", "0", "--USER_Z TO 1/USER_Z", "CASE --USER_Z TO 1/USER_Z"},
		{"skipped upper", "USER_Z=0\nUSER_S=1", "0", "USER_S TO 1/USER_Z", "PRINTV 1/USER_L"},
		{"invalid select type", "USER_Z=0", "\"x\"", "1/USER_Z", "PRINTV 1/USER_L"},
		{"invalid later type", "USER_Z=0", "0", "1/USER_Z,\"x\"", "PRINTV 1/USER_L"},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\n#DIM USER_S\n#DIM USER_L\nSKIPDISP 0\n" + test.setup + "\nSELECTCASE " + test.selection + "\nCASE " + test.clause + "\nPRINTL body\nENDSELECT\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
			line := 0
			for index, text := range strings.Split(source, "\n") {
				if text == test.failed {
					line = index + 1
				}
			}
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
				var lines []int
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA146" {
						lines = append(lines, diagnostic.Line)
					}
				}
				if len(lines) != 1 || lines[0] != line {
					t.Fatalf("%s ERA146 lines = %v, want %d: %+v", engine, lines, line, result.Diagnostics)
				}
			}
		})
	}
}

func TestCaseConstructionPreservesUnrelatedValues(t *testing.T) {
	for _, expression := range []string{"STRLENS(\"a\")", "TOSTR(1)"} {
		selection := "0"
		if strings.HasPrefix(expression, "TOSTR") {
			selection = "\"0\""
		}
		source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nSELECTCASE " + selection + "\nCASE " + expression + "\nPRINTL body\nENDSELECT\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n"
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146" && diagnostic.Line == 10
			}
			if !found {
				t.Fatalf("%s %s: %+v", engine, expression, result.Diagnostics)
			}
		}
	}
}

func TestForCounterAdmissionAndOmittedStart(t *testing.T) {
	for _, test := range []struct {
		name, setup, header, first string
		firstCode                  string
	}{
		{"string start", "USER_Z=0", "FOR USER_S,\"a\",1/USER_Z", "FOR USER_S,\"a\",1/USER_Z", "ERA156"},
		{"character target", "USER_Z=0", "FOR CFLAG:0:0,1/USER_Z,1", "FOR CFLAG:0:0,1/USER_Z,1", "ERA156"},
		{"constant target", "USER_Z=0", "FOR USER_K,1/USER_Z,1", "FOR USER_K,1/USER_Z,1", "ERA156"},
		{"omitted start end", "USER_Z=1", "FOR USER_Z,,1/USER_Z", "FOR USER_Z,,1/USER_Z", "ERA146"},
		{"omitted start step", "USER_Z=1", "FOR USER_Z,,1,1/USER_Z", "FOR USER_Z,,1,1/USER_Z", "ERA146"},
		{"omitted start completes", "USER_Z=1", "FOR USER_Z,,1/(USER_Z+1)", "PRINTV 1/USER_L", "ERA146"},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_Z\n#DIM USER_S\n#DIM USER_L\n#DIM CONST USER_K=0\nSKIPDISP 0\n" + test.setup + "\n" + test.header + "\nBREAK\nNEXT\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
			line := 0
			for index, text := range strings.Split(source, "\n") {
				if text == test.first {
					line = index + 1
				}
			}
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
				found := false
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == test.firstCode && diagnostic.Line == line {
						found = true
					}
					if diagnostic.Code == "ERA146" && diagnostic.Line != line {
						t.Fatalf("%s unexpected divisor: %+v", engine, result.Diagnostics)
					}
				}
				if !found {
					t.Fatalf("%s missing %s at %d: %+v", engine, test.firstCode, line, result.Diagnostics)
				}
			}
		})
	}
}

func TestWhileFirstFalseConditionRetainsIncrement(t *testing.T) {
	for _, body := range []string{"PRINTL body", "CONTINUE", "IF RAND:2\nBREAK\nENDIF"} {
		source := "@MAIN\n#DIM USER_Z\nUSER_Z=-1\nSKIPDISP 0\nWHILE ++USER_Z\n" + body + "\nWEND\nPRINTV 1/USER_Z\nRETURN\n"
		line := 0
		for index, text := range strings.Split(source, "\n") {
			if text == "PRINTV 1/USER_Z" {
				line = index + 1
			}
		}
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146" && diagnostic.Line == line
			}
			if !found {
				t.Fatalf("%s %s: %+v", engine, body, result.Diagnostics)
			}
		}
	}
}

func TestWhileBodyCanBeEnteredByGoto(t *testing.T) {
	source := "@MAIN\n#DIM USER_Z\nUSER_Z=-1\nSKIPDISP 0\nIF RAND:2\nGOTO INNER\nENDIF\nWHILE ++USER_Z\n$INNER\nUSER_Z=1\nBREAK\nWEND\nPRINTV 1/USER_Z\nRETURN\n"
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA146" && diagnostic.Line == 13 {
				t.Fatalf("%s: %+v", engine, result.Diagnostics)
			}
		}
	}
}

func TestRejectedCaseContinuesToFollowingCase(t *testing.T) {
	for _, test := range []struct {
		name, first, next string
		construction      bool
	}{
		{"wrong dynamic type", "1/USER_Z", "CASEELSE", false},
		{"wrong literal type", "1", "CASEELSE", false},
		{"wrong type before matching string", "1/USER_Z", "CASE \"x\"", false},
		{"wrong later clause", "1/USER_Z,\"x\"", "CASEELSE", false},
		{"failed construction", "1/USER_Z,1/0", "CASEELSE", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			selectValue := "\"x\""
			if test.name == "wrong later clause" || test.construction {
				selectValue = "0"
			}
			source := "@MAIN\n#DIM USER_Z\n#DIM USER_X\nUSER_Z=0\nUSER_X=1\nSKIPDISP 0\nSELECTCASE " + selectValue + "\nCASE " + test.first + "\nUSER_X=1\n" + test.next + "\nUSER_X=0\nENDSELECT\nPRINTV 1/USER_X\nRETURN\n"
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
				var lines []int
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA146" {
						lines = append(lines, diagnostic.Line)
					}
				}
				if test.construction {
					if len(lines) != 2 || lines[0] != 8 || lines[1] != 13 {
						t.Fatalf("%s got %v: %+v", engine, lines, result.Diagnostics)
					}
				} else if len(lines) != 1 || lines[0] != 13 {
					t.Fatalf("%s got %v: %+v", engine, lines, result.Diagnostics)
				}
			}
		})
	}
}

func TestSkippedCaseStillConstructsEveryOperand(t *testing.T) {
	for _, clause := range []string{"0,1/0", "1 TO 1/0", "1/USER_Z,1/0"} {
		source := "@MAIN\n#DIM USER_Z\n#DIM USER_L\nUSER_Z=0\nSKIPDISP 0\nSELECTCASE 0\nCASE " + clause + "\nPRINTL case\nENDSELECT\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
			var lines []int
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					lines = append(lines, diagnostic.Line)
				}
			}
			if len(lines) != 2 || lines[0] != 7 || lines[1] != 11 {
				t.Fatalf("%s %s: %v: %+v", engine, clause, lines, result.Diagnostics)
			}
		}
	}
}

func TestUnselectedNonconstantCaseDivisionDoesNotFailConstruction(t *testing.T) {
	source := "@MAIN\n#DIM USER_Z\n#DIM USER_X\nUSER_Z=1\nUSER_X=1\nSKIPDISP 0\nSELECTCASE 0\nCASE 0,USER_Z/0\nUSER_X=1\nCASEELSE\nUSER_X=0\nENDSELECT\nPRINTV 1/USER_X\nRETURN\n"
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA146" {
				t.Fatalf("%s: %+v", engine, result.Diagnostics)
			}
		}
	}
}

func TestRepeatCounterAndMutatingEnd(t *testing.T) {
	for _, test := range []struct {
		name, setup, loop, body string
		first                   int
	}{
		{"normal REND increments COUNT", "USER_Z=0", "1", "PRINTL body", 9},
		{"mutating end fails", "USER_Z=1", "1/(--USER_Z)", "PRINTL body", 6},
		{"mutating end completes", "USER_Z=0", "1/(++USER_Z)", "PRINTL body", 11},
	} {
		t.Run(test.name, func(t *testing.T) {
			post := "COUNT+1"
			if test.name == "normal REND increments COUNT" {
				post = "COUNT-1"
			}
			source := "@MAIN\n#DIM USER_Z\n#DIM USER_L\nSKIPDISP 0\n" + test.setup + "\nREPEAT " + test.loop + "\n" + test.body + "\nREND\nPRINTV 1/(" + post + ")\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
				var lines []int
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA146" {
						lines = append(lines, diagnostic.Line)
					}
				}
				if len(lines) != 1 || lines[0] != test.first {
					t.Fatalf("%s %s: %v: %+v", engine, test.name, lines, result.Diagnostics)
				}
			}
		})
	}
}
