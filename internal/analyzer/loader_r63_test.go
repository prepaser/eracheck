package analyzer

import "testing"

func TestInvalidMethodHeaderRetainsConstructedBodyErrors(t *testing.T) {
	for _, reduction := range []string{"NO", "YES"} {
		t.Run(reduction, func(t *testing.T) {
			files := map[string]string{
				"emuera.config": "Reduce argument on load:" + reduction + "\n",
				"ERB/main.erb":  "@MAIN\nCALLF USER_F\nRETURN\n@USER_F(ARG=1/0)\n#FUNCTION\nIF 1/0\nRETURNF 1\nENDIF\nRETURNF 1/0\nPRINTV 1/0\nREPEAT 1/0\nREND\n",
			}
			result := analyzeFixture(t, files, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			found := map[int]bool{}
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					found[diagnostic.Line] = true
				}
			}
			if !found[6] || found[9] != (reduction == "YES") || found[10] != (reduction == "YES") || found[11] != (reduction == "YES") {
				t.Fatalf("unexpected construction errors: %+v", result.Diagnostics)
			}
		})
	}
}

func TestInvalidHeaderKeepsBodySyntaxChecks(t *testing.T) {
	files := map[string]string{
		"ERB/main.erb": "@USER_F(ARG\n#FUNCTION\nIF STRLENS(1)\nENDIF\nIF \"a\"+1\nENDIF\nIF UNDEFINED_METHOD()\nENDIF\nIF 1/0\nENDIF\nRETURNF 0\n",
	}
	result := analyzeFixture(t, files, Options{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	want := map[int]string{1: "ERA050", 3: "ERA178", 5: "ERA159", 7: "ERA177", 9: "ERA146"}
	for _, diagnostic := range result.Diagnostics {
		if want[diagnostic.Line] == diagnostic.Code {
			delete(want, diagnostic.Line)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing %v: %+v", want, result.Diagnostics)
	}
}

func TestUnknownMacroFormalPreservesFunctionNameAndScope(t *testing.T) {
	files := map[string]string{
		"ERB/known.erh":    "#DEFINE FN USER_TARGET\n",
		"ERB/unknown.erh":  "#DEFINE IDX 0 ; α\n",
		"ERB/function.erb": "@FN(ARG:IDX)\nRETURN\n",
		"ERB/main.erb":     "@MAIN\nCALL USER_TARGET\nRETURN\n",
	}
	result := analyzeFixture(t, files, Options{Engine: "common", World: "closed", AnalysisLevel: "full"})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA037" || diagnostic.Code == "ERA100" {
			t.Fatalf("known function scope lost: %+v", result.Diagnostics)
		}
	}
}

func TestUnknownMacroFormalDoesNotProveBodyExecution(t *testing.T) {
	files := map[string]string{
		"ERB/unknown.erh": "#DEFINE IDX α\n",
		"ERB/main.erb":    "@USER_F(ARG:IDX)\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n",
	}
	result := analyzeFixture(t, files, Options{Engine: "common", World: "closed", AnalysisLevel: "full"})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" || diagnostic.Code == "ERA037" {
			t.Fatalf("uncertain formal supplied runtime proof: %+v", result.Diagnostics)
		}
	}
}

func TestAgreedMacroNameKeepsUnrelatedBuiltinChecks(t *testing.T) {
	files := map[string]string{
		"ERB/macros.erh":    "#DEFINE FN USER_OTHER ; α\n",
		"ERB/ambiguous.erb": "@FN(ARGS)\n#FUNCTIONS\nRETURNF \"x\"\n",
		"ERB/check.erb":     "@USER_CHECK\n#DIMS USER_S\nUSER_S '= STRLENS(\"x\")\nRETURN\n",
	}
	result := analyzeFixture(t, files, Options{Engine: "common", World: "closed", AnalysisLevel: "full"})
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA148" && diagnostic.Line == 3 {
			return
		}
	}
	t.Fatalf("unrelated builtin type lost: %+v", result.Diagnostics)
}

func TestUnknownMacroFunctionMayShadowBuiltin(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			files := map[string]string{
				"ERB/macros.erh":    "#DEFINE FN STRLENS ; α\n",
				"ERB/ambiguous.erb": "@FN(ARGS)\n#FUNCTIONS\nRETURNF \"x\"\n",
				"ERB/check.erb":     "@USER_CHECK\n#DIMS USER_S\nUSER_S '= STRLENS(\"x\")\nUSER_S '= STRLENS(\"x\")+\"a\"\nPRINTS STRLENS(\"x\")+\"a\"\nPRINTFORM %STRLENS(\"x\")%\nRETURN\n",
			}
			result := analyzeFixture(t, files, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA148" || diagnostic.Code == "ERA159" {
					t.Fatalf("possible method was rejected: %+v", result.Diagnostics)
				}
			}
		})
	}
}
