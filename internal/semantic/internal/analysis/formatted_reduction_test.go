package analysis

import (
	"strings"
	"testing"
)

func TestEscapedFormattedDelimitersStayLiteral(t *testing.T) {
	for _, source := range []string{`@"\{1/0\}{1}"`, `@"{1}\{1/0\}"`, `@"\%TOSTR(1/0)\%{1}"`} {
		for _, where := range []string{"header", "private", "global"} {
			files := map[string]string{"main.erb": "@MAIN\nRETURN\n"}
			code, line := "ERA170", 1
			switch where {
			case "header":
				files["main.erb"] = "@USER_A(ARGS=" + source + ")\nRETURN\n@MAIN\nRETURN\n"
				code = "ERA176"
			case "private":
				files["main.erb"] = "@USER_A\n#DIMS USER_P=" + source + "\nRETURN\n@MAIN\nRETURN\n"
				line = 2
			case "global":
				files["global.erh"] = "#DIMS USER_S=" + source + "\n"
			}
			result := analyzeInitialValueFiles(t, files)
			if hasInitialValueCandidate(result, code, line) {
				t.Errorf("%s/%s: escaped literal rejected: %#v", where, source, result.Candidates)
			}
		}
	}
}

func TestFormattedWidthFailureStopsLaterInitializer(t *testing.T) {
	for _, tc := range []struct {
		width string
		fault bool
	}{
		{"-1", false}, {"0", true}, {"4294967295", false}, {"4294967296", true},
	} {
		source := "@USER_A\n#DIMS USER_P,2=@\"{1," + tc.width + "}\",@\"{GETNUM(ITEMPRICE,\"\",++USER_X)}\"\nRETURN\n@USER_B(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n@MAIN\nRETURN\n"
		result := analyzeInitialValueFiles(t, map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
		if got := hasInitialValueCandidate(result, "ERA176", 4); got != tc.fault {
			t.Errorf("width %s: later fault=%v, want %v; candidates=%#v", tc.width, got, tc.fault, result.Candidates)
		}
		if got := hasInitialValueCandidate(result, "ERA170", 2); got == tc.fault {
			t.Errorf("width %s: declaration fault=%v; candidates=%#v", tc.width, got, result.Candidates)
		}
	}
}

func TestFormattedTripleRespectsRuntimeOption(t *testing.T) {
	for _, tc := range []struct {
		option string
		fault  bool
	}{{"NO", false}, {"YES", true}} {
		source := "@USER_A\n#DIMS USER_P,2=@\"***\",@\"{GETNUM(ITEMPRICE,\"\",++USER_X)}\"\nRETURN\n@USER_B(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n@MAIN\nRETURN\n"
		result := analyzeInitialValueFiles(t, map[string]string{"emuera.config": "SystemIgnoreTripleSymbol:" + tc.option + "\nDo not process triple symbols inside FORM:" + tc.option + "\n", "global.erh": "#DIM USER_X=0\n", "main.erb": source})
		if got := hasInitialValueCandidate(result, "ERA176", 4); got != tc.fault {
			t.Errorf("option %s: later fault=%v, want %v; candidates=%#v", tc.option, got, tc.fault, result.Candidates)
		}
	}
}

func TestFormattedReductionStopsAtEarlierFailure(t *testing.T) {
	for _, tc := range []struct {
		first string
		fault bool
	}{{"SQRT(-1)", false}, {"SQRT(1)", true}} {
		result := analyzeInitialValueFiles(t, map[string]string{"global.erh": "#DIMS USER_S=@\"{" + tc.first + "}{1/0}\"\n"})
		division := false
		for _, candidate := range result.Candidates {
			division = division || candidate.Code == "ERA170" && strings.Contains(candidate.Message, "division or remainder by zero")
		}
		if division != tc.fault {
			t.Errorf("%s: division=%v, want %v; candidates=%#v", tc.first, division, tc.fault, result.Candidates)
		}
	}
	for _, first := range []string{`SQRT("x")`, `ABS(1,2)`} {
		source := "@USER_A(ARGS=@\"{" + first + "}{1/0}\")\nRETURN\n@MAIN\nRETURN\n"
		result := analyzeInitialValueFiles(t, map[string]string{"main.erb": source})
		found := false
		for _, candidate := range result.Candidates {
			if candidate.Code == "ERA176" {
				found = true
				if strings.Contains(candidate.Message, "division or remainder by zero") {
					t.Errorf("%s: reported unreachable division: %#v", first, result.Candidates)
				}
			}
		}
		if !found {
			t.Errorf("%s: missing earlier construction failure: %#v", first, result.Candidates)
		}
	}
}

func TestFormattedTypesAndPercentWidth(t *testing.T) {
	for _, tc := range []struct {
		source string
		fault  bool
	}{
		{`@"%"text",-1%"`, false},
		{`@"{"text",-1}{1/0}"`, true},
		{`@"{1,"text"}{1/0}"`, true},
	} {
		result := analyzeInitialValueFiles(t, map[string]string{"main.erb": "@USER_A(ARGS=" + tc.source + ")\nRETURN\n@MAIN\nRETURN\n"})
		found := false
		for _, candidate := range result.Candidates {
			if candidate.Code == "ERA176" {
				found = true
				if strings.Contains(candidate.Message, "division or remainder by zero") || strings.Contains(candidate.Message, "negative numeric format width") {
					t.Errorf("%s: wrong failure frontier: %#v", tc.source, result.Candidates)
				}
			}
		}
		if found != tc.fault {
			t.Errorf("%s: fault=%v want %v: %#v", tc.source, found, tc.fault, result.Candidates)
		}
	}
}

func TestFormattedMetadataCallReducesBeforeWidthAndLaterHeaders(t *testing.T) {
	for _, tc := range []struct {
		width       string
		headerFault bool
		laterFault  bool
	}{
		{"", false, false},
		{",-1", true, true},
		{",0", false, false},
	} {
		divisor := "USER_X"
		if tc.laterFault {
			divisor = "USER_X-1"
		}
		source := "@USER_A(ARGS=@\"{GETNUM(ITEMPRICE,\"\",++USER_X)" + tc.width + "}\")\nRETURN\n@USER_B(ARG=GETNUM(ITEMPRICE,\"\",1/(" + divisor + ")))\nRETURN\n@MAIN\nRETURN\n"
		result := analyzeInitialValueFiles(t, map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
		if got := hasInitialValueCandidate(result, "ERA176", 1); got != tc.headerFault {
			t.Errorf("width %q: first header fault=%v, want %v; candidates=%#v", tc.width, got, tc.headerFault, result.Candidates)
		}
		if got := hasInitialValueCandidate(result, "ERA176", 3); got != tc.laterFault {
			t.Errorf("width %q: later header fault=%v, want %v; candidates=%#v", tc.width, got, tc.laterFault, result.Candidates)
		}
	}
}

func TestPrivateInitializerReadsMutableArrayAsNonconstant(t *testing.T) {
	for _, tc := range []struct {
		declaration string
		expression  string
		nonconstant bool
	}{
		{"#DIM USER_C,3=1,2,3", "USER_C:0", true},
		{"#DIM USER_C,3=1,2,3", "USER_C:1", true},
		{"#DIM USER_C=1", "USER_C:0", true},
		{"#DIM USER_C,3=1,2,3", "USER_C", true},
		{"#DIM CONST USER_C,3=1,2,3", "USER_C:0", false},
		{"#DIM USER_C,3=1,2,3", "USER_C:3", false},
	} {
		result := analyzeInitialValueFiles(t, map[string]string{"global.erh": tc.declaration + "\n", "main.erb": "@USER_A\n#DIM USER_P=" + tc.expression + "\nRETURN\n@MAIN\nRETURN\n"})
		if got := hasInitialValueCandidate(result, "ERA170", 2); got != tc.nonconstant {
			t.Errorf("%s/%s: nonconstant=%v want %v: %#v", tc.declaration, tc.expression, got, tc.nonconstant, result.Candidates)
		}
	}
}

func TestFormattedDefaultReadsMutableArrayAsNonconstant(t *testing.T) {
	for _, tc := range []struct {
		declaration string
		fault       bool
	}{
		{"#DIM USER_C,3=1,2,3", true},
		{"#DIM CONST USER_C,3=1,2,3", false},
	} {
		result := analyzeInitialValueFiles(t, map[string]string{"global.erh": tc.declaration + "\n", "main.erb": "@USER_A(ARGS=@\"{USER_C:0}\")\nRETURN\n@MAIN\nRETURN\n"})
		if got := hasInitialValueCandidate(result, "ERA176", 1); got != tc.fault {
			t.Errorf("%s: fault=%v want %v: %#v", tc.declaration, got, tc.fault, result.Candidates)
		}
	}
}

func TestFormattedGlobalFailurePreservesEarlierEffects(t *testing.T) {
	globals := "#DIM USER_X=0\n#DIMS USER_S=@\"{GETNUM(ITEMPRICE,\"\",++USER_X)}{1/0}\"\n"
	source := "@USER_A(ARG=GETNUM(ITEMPRICE,\"\",1/USER_X))\nRETURN\n@USER_B(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n@MAIN\nRETURN\n"
	result := analyzeInitialValueFiles(t, map[string]string{"global.erh": globals, "main.erb": source})
	for _, tc := range []struct {
		code string
		line int
		want bool
	}{{"ERA170", 2, true}, {"ERA176", 1, false}, {"ERA176", 3, true}} {
		if got := hasInitialValueCandidate(result, tc.code, tc.line); got != tc.want {
			t.Errorf("%s line %d: got %v, want %v; candidates=%#v", tc.code, tc.line, got, tc.want, result.Candidates)
		}
	}
}
