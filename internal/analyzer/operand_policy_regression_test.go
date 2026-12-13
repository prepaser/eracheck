package analyzer

import (
	"strings"
	"testing"
)

func TestFunctionDefaultRuntimeBoundaries(t *testing.T) {
	for _, level := range []string{"light", "full"} {
		for _, test := range []struct {
			name, engine, source, config string
			want                         bool
		}{
			{"common-recognition", "common", "@F(ARGS = GETDOINGFUNCTION())\nRETURN\n@MAIN\nRETURN\n", "", false},
			{"em-string-default", "emuera-em", "@F(ARGS = GETDOINGFUNCTION())\nRETURN\n@MAIN\nRETURN\n", "", false},
			{"em-numeric-default", "emuera-em", "@F(NUM = GETDOINGFUNCTION())\n#DIM NUM\nRETURN\n@MAIN\nRETURN\n", "", true},
			{"modern-em-ignores-legacy-name-setting", "emuera-em", "@F(NUM = getdoingfunction())\n#DIM NUM\nRETURN\n@MAIN\nRETURN\n", "CompatiFunctionNoignoreCase:YES\nCompatiFunctionNoignoreCase:NO\n", true},
		} {
			t.Run(level+"/"+test.name, func(t *testing.T) {
				result := analyzeFixture(t, map[string]string{facadeTestFile: test.source, "emuera.config": test.config}, Options{Engine: test.engine, AnalysisLevel: level})
				found := false
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA176" && diagnostic.Line == 1 && strings.Contains(diagnostic.Message, "wrong type") {
						found = true
					} else if diagnostic.Severity == Error {
						t.Fatalf("unexpected default diagnostic: %+v", result.Diagnostics)
					}
				}
				if found != test.want {
					t.Fatalf("ERA176=%t, want %t: %+v", found, test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestReleaseSummaryIgnoresDebugOperands(t *testing.T) {
	for _, statement := range []string{"ASSERT 0", "ASSERT 1 / 0", "DEBUGPRINT 1 / 0"} {
		for _, debug := range []bool{false, true} {
			result := analyzeFixture(t, map[string]string{
				facadeTestFile: "@MAIN\nRESULT = 1 / ZERO()\n@ZERO\n#FUNCTION\n" + statement + "\nRETURNF 0\n",
			}, Options{Engine: "emuera-em", Debug: debug})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146" && diagnostic.Line == 2
			}
			if found == debug {
				t.Errorf("%s debug=%t: caller ERA146=%t: %+v", statement, debug, found, result.Diagnostics)
			}
		}
	}
}

func TestDebugSummaryPreservesOrdinaryCalls(t *testing.T) {
	for _, test := range []struct {
		source, code string
		line         int
	}{
		{"@MAIN\nRESULT = 1 / ZERO()\n@ZERO\n#FUNCTION\nRETURNF 0\n", "ERA146", 2},
		{"@MAIN\nCALL STOP\nPRINTL dead\n@STOP\nWHILE 1\nWEND\n", "ERA200", 3},
	} {
		result := analyzeFixture(t, map[string]string{facadeTestFile: test.source}, Options{Engine: "emuera-em", Debug: true})
		found := false
		for _, diagnostic := range result.Diagnostics {
			found = found || diagnostic.Code == test.code && diagnostic.Line == test.line
		}
		if !found {
			t.Errorf("debug summary lost %s: %+v", test.code, result.Diagnostics)
		}
	}
}

func TestRawOutputSummaryPreservesCallerFacts(t *testing.T) {
	for _, text := range []string{"STOP()", "literal text"} {
		result := analyzeFixture(t, map[string]string{
			"globals.erh":  "#DIM GLOBAL VALUE\n",
			facadeTestFile: "@MAIN\nVALUE = 0\nCALL HELP\nRESULT = 1 / VALUE\n@HELP\nPRINTL " + text + "\nRETURN\n@STOP\n#FUNCTION\nWHILE 1\nWEND\nRETURNF 1\n",
		}, Options{Engine: "emuera-em"})
		found := false
		for _, diagnostic := range result.Diagnostics {
			found = found || diagnostic.Code == "ERA146" && diagnostic.Line == 4
		}
		if !found {
			t.Errorf("raw output %q lost caller fact: %+v", text, result.Diagnostics)
		}
	}
}

func TestCaseUncertaintyDoesNotInventSourceFailures(t *testing.T) {
	for _, level := range []string{"minimal", "light", "full"} {
		for _, test := range []struct {
			name, config, header, source, code string
			wantFailure                        bool
		}{
			{"macro-expansion", "Ignore case:YES\nIgnore case:NO\n", "#DIM GLOBAL FOO = 1\n#DEFINE foo 1 / 0\n", "@MAIN\nRESULT = FOO\n", "ERA146", false},
			{"macro-redefinition", "Ignore case:YES\nIgnore case:NO\n", "#DEFINE foo 1\n#DEFINE FOO 2\n", "@MAIN\nPRINTL foo\n", "ERA143", false},
			{"variable-case-block", "Ignore case:YES\nIgnore case:NO\n", "", "@MAIN\nif 1\n", "ERA023", false},
			{"function-case-block", "Do not ignore case for functions and attributes:NO\nDo not ignore case for functions and attributes:YES\n", "", "@MAIN\nif 1\n", "ERA023", true},
		} {
			t.Run(level+"/"+test.name, func(t *testing.T) {
				result := analyzeFixture(t, map[string]string{
					"emuera.config": test.config, "globals.erh": test.header, facadeTestFile: test.source,
				}, Options{Engine: "emuera-em", AnalysisLevel: level})
				found := false
				for _, diagnostic := range result.Diagnostics {
					found = found || diagnostic.Code == test.code
				}
				if found != test.wantFailure {
					t.Fatalf("source failure = %v, want %v: %+v", found, test.wantFailure, result.Diagnostics)
				}
			})
		}
	}
}

func TestQualifiedActualKeepsExactOwnerUnderUnknownPolicy(t *testing.T) {
	config := "Ignore case:YES\nDo not ignore case for functions and attributes:NO\nDo not ignore case for functions and attributes:YES\n"
	for _, test := range []struct {
		name, source, code string
	}{
		{"string", "@Other\n#LOCALSSIZE 2\nRETURN\n@TARGET(ARG)\nRETURN\n@MAIN\nCALL TARGET, LOCALS@Other\n", "ERA154"},
		{"rank", "@Other\n#LOCALSIZE 2\nRETURN\n@TARGET(OUT)\n#DIM REF OUT,0,0\nRETURN\n@MAIN\nCALL TARGET, LOCAL@Other\n", "ERA172"},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeFixture(t, map[string]string{"emuera.config": config, facadeTestFile: test.source}, Options{Engine: "emuera-em"})
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == test.code {
					return
				}
			}
			t.Fatalf("qualified actual lost %s: %+v", test.code, result.Diagnostics)
		})
	}
}
