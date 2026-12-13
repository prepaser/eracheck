package analyzer

import (
	"strings"
	"testing"
)

func TestCaseConstructionSkipsFaultingClause(t *testing.T) {
	for _, clause := range []string{
		"IS\t< 1/0",
		"IS<1/0",
		"0 ? 1/0 # 2",
		"0 && (1/0)",
		"1 || (1/0)",
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+clause, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nSELECTCASE 0\nCASE " + clause + "\nPRINTL unreachable\nCASEELSE\nPRINTV 1/USER_Z\nENDSELECT\nRETURN\n"
				result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
				var failure, tail bool
				for _, diagnostic := range result.Diagnostics {
					failure = failure || diagnostic.Code == "ERA146" && diagnostic.Line == 6
					tail = tail || diagnostic.Code == "ERA146" && diagnostic.Line == 9
				}
				if !failure || !tail {
					t.Fatalf("diagnostics: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestFirstLoopConditionUsesSourceEntry(t *testing.T) {
	for _, test := range []struct {
		name, setup, loop string
		first, tail       bool
	}{
		{"while zero", "USER_Z=0", "WHILE 1/USER_Z\nPRINTL body\nWEND", true, false},
		{"while nonzero", "USER_Z=1", "WHILE 1/USER_Z\nBREAK\nWEND", false, true},
		{"repeat zero", "USER_Z=1", "REPEAT (--USER_Z)+1/USER_Z\nPRINTL body\nREND", true, false},
		{"repeat nonzero", "USER_Z=2", "REPEAT (--USER_Z)+1/USER_Z\nBREAK\nREND", false, true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_Z\n#DIM USER_L\nSKIPDISP 0\n" + test.setup + "\n" + test.loop + "\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
				result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
				var first, tail bool
				for _, diagnostic := range result.Diagnostics {
					first = first || diagnostic.Code == "ERA146" && diagnostic.Line == 6
					tail = tail || diagnostic.Code == "ERA146" && diagnostic.Line == 10
				}
				if first != test.first || tail != test.tail {
					t.Fatalf("first=%t tail=%t diagnostics: %+v", first, tail, result.Diagnostics)
				}
			})
		}
	}
}

func TestFirstCaseArithmeticDivisor(t *testing.T) {
	for _, test := range []struct {
		name, initial string
		first, tail   bool
	}{
		{"zero", "0", true, false},
		{"nonzero", "8", false, true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_Z\n#DIM USER_L\nSKIPDISP 0\nUSER_Z=" + test.initial + "\nSELECTCASE 4\nCASE IS / USER_Z\nUSER_L=0\nCASEELSE\nUSER_L=0\nENDSELECT\nPRINTV 1/USER_L\nRETURN\n"
				result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
				var first, tail bool
				for _, diagnostic := range result.Diagnostics {
					first = first || diagnostic.Code == "ERA146" && diagnostic.Line == 7
					tail = tail || diagnostic.Code == "ERA146" && diagnostic.Line == 12
				}
				if first != test.first || tail != test.tail {
					t.Fatalf("first=%t tail=%t diagnostics: %+v", first, tail, result.Diagnostics)
				}
			})
		}
	}
}

func TestCaseRejectsLaterMixedTypeBeforeMatching(t *testing.T) {
	for _, test := range []struct {
		name, clause, method string
		typeError, body      bool
	}{
		{"numeric builtin", `"a",STRLENS("b")`, "", true, false},
		{"numeric variable", `"a",USER_N`, "", true, false},
		{"numeric arithmetic", `"a",1+1`, "", true, false},
		{"string clauses", `"a","b"`, "", false, true},
		{"string override", `"a",STRLENS("b")`, "@STRLENS(ARGS)\n#FUNCTIONS\nRETURNF \"s\"\n", false, true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_Z\n#DIM USER_N\nUSER_Z=0\nUSER_N=1\nSKIPDISP 0\nSELECTCASE \"a\"\nCASE " + test.clause + "\nPRINTV 1/USER_Z\nCASEELSE\nPRINTL ok\nENDSELECT\nRETURN\n" + test.method
				result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
				var badType, body bool
				for _, diagnostic := range result.Diagnostics {
					badType = badType || diagnostic.Code == "ERA049" && diagnostic.Line == 8
					body = body || diagnostic.Code == "ERA146" && diagnostic.Line == 9
				}
				if badType != test.typeError || body != test.body {
					t.Fatalf("typeError=%t body=%t diagnostics: %+v", badType, body, result.Diagnostics)
				}
			})
		}
	}
}

func TestFirstCaseLiteralZeroOperator(t *testing.T) {
	for _, operator := range []string{"/", "%"} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+operator, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_L\nUSER_L=1\nSKIPDISP 0\nSELECTCASE 4\nCASE IS " + operator + " 0\nUSER_L=1\nCASEELSE\nUSER_L=0\nENDSELECT\nPRINTV 1/USER_L\nRETURN\n"
				result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
				var first, tail bool
				for _, diagnostic := range result.Diagnostics {
					first = first || diagnostic.Code == "ERA146" && diagnostic.Line == 6
					tail = tail || diagnostic.Code == "ERA146" && diagnostic.Line == 11
				}
				if !first || tail {
					t.Fatalf("first=%t tail=%t diagnostics: %+v", first, tail, result.Diagnostics)
				}
			})
		}
	}
}

func TestFirstControlFailureWithEquivalentExpressions(t *testing.T) {
	for _, test := range []struct {
		name, setup, control string
		first, tail          bool
	}{
		{"wrapped divisor", "USER_Z=0", "WHILE 1/(USER_Z+0)\nPRINTL body\nWEND", true, false},
		{"comparison", "USER_Z=0", "WHILE 1/USER_Z > 0\nPRINTL body\nWEND", true, false},
		{"preceding literal output", "USER_Z=0\nPRINTL hello", "WHILE 1/USER_Z\nPRINTL body\nWEND", true, false},
		{"nonzero", "USER_Z=1", "WHILE 1/(USER_Z+0)\nBREAK\nWEND", false, true},
		{"short circuit", "USER_Z=0", "WHILE 0 && 1/USER_Z\nPRINTL body\nWEND", false, true},
		{"unselected arm", "USER_Z=0", "WHILE 0 ? 1/USER_Z # 0\nPRINTL body\nWEND", false, true},
		{"unknown input", "USER_Z=RAND(2)", "WHILE 1/USER_Z\nPRINTL body\nWEND", false, true},
		{"later case", "USER_Z=0", "SELECTCASE 4\nCASE 3\nPRINTL prior\nCASE IS / USER_Z\nPRINTL body\nCASEELSE\nPRINTL else\nENDSELECT", true, false},
		{"earlier matching case", "USER_Z=0", "SELECTCASE 4\nCASE 4\nPRINTL prior\nCASE IS / USER_Z\nPRINTL body\nCASEELSE\nPRINTL else\nENDSELECT", false, true},
		{"earlier uncertain case", "USER_Z=0", "SELECTCASE 4\nCASE RAND(2)\nPRINTL prior\nCASE IS / USER_Z\nPRINTL body\nCASEELSE\nPRINTL else\nENDSELECT", false, true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				prefix := "@MAIN\n#DIM USER_Z\n#DIM USER_L\nSKIPDISP 0\n" + test.setup + "\n"
				source := prefix + test.control + "\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
				result := analyzeFixture(t, map[string]string{facadeTestFile: source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
				first, tail := false, false
				tailLine := strings.Count(prefix+test.control+"\nUSER_L=0\n", "\n") + 1
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA146" {
						first = first || diagnostic.Line < tailLine
						tail = tail || diagnostic.Line == tailLine
					}
				}
				if first != test.first || tail != test.tail {
					t.Fatalf("first=%t tail=%t diagnostics: %+v", first, tail, result.Diagnostics)
				}
			})
		}
	}
}
