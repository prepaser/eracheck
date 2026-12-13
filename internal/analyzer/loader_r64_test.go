package analyzer

import "testing"

func TestAgreedDecodedMacroEffects(t *testing.T) {
	for _, test := range []struct {
		name, header string
		wantType     bool
	}{
		{"multiple names", "#DEFINE FN USER_OTHER ; α\n#DEFINE SECOND USER_NEXT\n", true},
		{"real shadow", "#DEFINE FN STRLENS ; α\n#DEFINE SECOND USER_NEXT\n", false},
		{"uncertain conditional", "[IF_FEATURE]\n#DEFINE FN USER_OTHER ; α\n[ELSE]\n#DEFINE FN STRLENS\n[ENDIF]\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			files := map[string]string{
				"ERB/macros.erh":  test.header,
				"ERB/methods.erb": "@FN(ARGS)\n#FUNCTIONS\nRETURNF \"x\"\n",
				"ERB/check.erb":   "@MAIN\n#DIMS USER_S\nUSER_S '= STRLENS(\"x\")\nRETURN\n",
			}
			result := analyzeFixture(t, files, Options{Engine: "common", World: "closed", AnalysisLevel: "full"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA148" && diagnostic.Line == 3
			}
			if found != test.wantType {
				t.Fatalf("type diagnostic = %t, want %t: %+v", found, test.wantType, result.Diagnostics)
			}
		})
	}
}

func TestAgreedDecodedExpressionMacro(t *testing.T) {
	for _, test := range []struct {
		name, value string
		want        bool
	}{
		{"zero", "(1-1)", true},
		{"nonzero", "(2-1)", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			files := map[string]string{
				"ERB/macros.erh": "#DEFINE USER_TESTZERO " + test.value + " ; α\n#DEFINE OTHER 1\n",
				"ERB/main.erb":   "@MAIN\nSKIPDISP 0\nPRINTV 1/USER_TESTZERO\nRETURN\n",
			}
			result := analyzeFixture(t, files, Options{Engine: "common", World: "closed", AnalysisLevel: "full"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == "ERA146" && diagnostic.Line == 3
			}
			if found != test.want {
				t.Fatalf("zero divisor = %t, want %t: %+v", found, test.want, result.Diagnostics)
			}
		})
	}
}
