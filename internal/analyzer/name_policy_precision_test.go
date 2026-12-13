package analyzer

import (
	"strings"
	"testing"
)

func TestCustomBuiltinDefaultRecognition(t *testing.T) {
	for _, level := range []string{"light", "full"} {
		for _, test := range []struct {
			engine, builtin, value string
			reason                 string
		}{
			{"emuera-em", "EXT", "EXT()", ""},
			{"emuera-1824", "GETDOINGFUNCTION", "GETDOINGFUNCTION()", ""},
			{"emuera-em", "", "EXT()", "undefined method"},
			{"emuera-em", "ABS", "ABS()", "invalid arguments"},
			{"emuera-em", "RAND", "RAND(2)", "non-foldable method"},
		} {
			result := analyzeFixture(t, map[string]string{
				facadeTestFile: "@F(ARG = " + test.value + ")\nRETURN\n@MAIN\nRETURN\n",
			}, Options{Engine: test.engine, World: "closed", Builtins: map[string]bool{test.builtin: test.builtin != ""}, AnalysisLevel: level})
			found := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA176" {
					found = true
					if test.reason != "" && !strings.Contains(diagnostic.Message, test.reason) {
						t.Errorf("%s %s %s: unexpected reason: %s", level, test.engine, test.value, diagnostic.Message)
					}
				}
			}
			if found != (test.reason != "") {
				t.Errorf("%s %s %s: ERA176=%t, want reason %q: %+v", level, test.engine, test.value, found, test.reason, result.Diagnostics)
			}
		}
	}
}

func TestExactNamesPreserveCertifiedDivisors(t *testing.T) {
	for _, test := range []struct {
		name, config, source string
		line                 int
		want                 bool
	}{
		{"lowercase-return", "Ignore case:NO\n", "@MAIN\nRESULT = 1 / zero()\n@zero\n#FUNCTION\nRETURNF 0\n", 2, true},
		{"uppercase-return", "Ignore case:NO\n", "@MAIN\nRESULT = 1 / ZERO()\n@ZERO\n#FUNCTION\nRETURNF 0\n", 2, true},
		{"distinct-return", "Ignore case:NO\n", "@MAIN\nRESULT=1/zero()\n@zero\n#FUNCTION\nRETURNF 1\n@ZERO\n#FUNCTION\nRETURNF 0\n", 2, false},
		{"exact-form-ref", "Ignore case:NO\n", "@MAIN\n#DIMS USER_NAME\n#DIM foo,1\n#DIM FOO,1\nUSER_NAME '= \"SET\"\nfoo=2\nFOO=1\nCALLFORM %USER_NAME%,foo\nRESULT=1/foo\n@SET(USER_REF)\n#DIM REF USER_REF\nUSER_REF=0\nRETURN\n", 9, true},
		{"distinct-form-ref", "Ignore case:NO\n", "@MAIN\n#DIMS USER_NAME\n#DIM foo,1\n#DIM FOO,1\nUSER_NAME '= \"SET\"\nfoo=2\nFOO=1\nCALLFORM %USER_NAME%,FOO\nRESULT=1/foo\n@SET(USER_REF)\n#DIM REF USER_REF\nUSER_REF=0\nRETURN\n", 9, false},
		{"unknown-form", "Ignore case:NO\n", "@MAIN(ARGS)\n#DIMS USER_NAME\n#DIM foo,1\nUSER_NAME '= ARGS\nfoo=2\nCALLFORM %USER_NAME%,foo\nRESULT=1/foo\n@SET(USER_REF)\n#DIM REF USER_REF\nUSER_REF=0\nRETURN\n", 7, false},
		{"folded-form-ref", "Ignore case:YES\n", "@MAIN\n#DIMS USER_NAME\n#DIM foo,1\nUSER_NAME '= \"SET\"\nfoo=2\nCALLFORM %USER_NAME%,foo\nRESULT=1/foo\n@SET(USER_REF)\n#DIM REF USER_REF\nUSER_REF=0\nRETURN\n", 7, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeFixture(t, map[string]string{
				facadeTestFile: test.source, "emuera.config": test.config,
			}, Options{Engine: "emuera-em", Proofs: true})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146" && diagnostic.Line == test.line
			}
			if found != test.want {
				t.Fatalf("ERA146=%t, want %t: %+v", found, test.want, result.Diagnostics)
			}
		})
	}
}

func TestLogicalDivisorEvaluation(t *testing.T) {
	for _, test := range []struct {
		value, expression string
		want              bool
	}{
		{"0", "N || (1/Z)", true},
		{"1", "N && (1/Z)", true},
		{"1", "N || (1/Z)", false},
		{"0", "N && (1/Z)", false},
		{"ARG", "N || (1/Z)", false},
	} {
		result := analyzeFixture(t, map[string]string{
			facadeTestFile: "@MAIN(ARG)\n#DIM N\n#DIM Z\nN=" + test.value + "\nZ=0\nRESULT=" + test.expression + "\n",
		}, Options{Engine: "emuera-em"})
		found := false
		for _, diagnostic := range result.Diagnostics {
			found = found || diagnostic.Code == "ERA146" && diagnostic.Line == 6
		}
		if found != test.want {
			t.Errorf("N=%s %s: ERA146=%t, want %t: %+v", test.value, test.expression, found, test.want, result.Diagnostics)
		}
	}
}

func TestLiteralLoadReductionChecksAllExpressionBranches(t *testing.T) {
	for _, expression := range []string{
		"0 && 1 / 0",
		"0 ? 1 / 0 # 1",
	} {
		t.Run(expression, func(t *testing.T) {
			result := analyzeFixture(t, map[string]string{
				facadeTestFile: "@MAIN\nPRINTV " + expression + "\n",
			}, Options{Engine: "emuera-em", AnalysisLevel: "full"})
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					return
				}
			}
			t.Fatalf("literal load-time division was missed: %+v", result.Diagnostics)
		})
	}
}
