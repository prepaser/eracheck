package integration

import (
	"fmt"
	"testing"
)

func TestHeaderConfigConstructionFrontier(t *testing.T) {
	for _, tc := range []struct {
		name, term, config  string
		constructionFailure bool
	}{
		{"character-partial", "CFLAG:0", "Do not auto-complete arguments for character variables:YES\n", true},
		{"character-implicit", "CFLAG:0", "Do not auto-complete arguments for character variables:NO\n", false},
		{"character-explicit", "CFLAG:0:0", "Do not auto-complete arguments for character variables:YES\n", false},
		{"rand-bare", "RAND", "", true},
		{"rand-zero", "RAND:(+0)", "", true},
		{"rand-compatible", "RAND:0", "Imitate behavior for RAND:YES\n", false},
		{"rand-nonzero", "RAND:1", "", false},
		{"rand-negation", "RAND:(-0)", "", false},
		{"rand-expression", "RAND:(1-1)", "", false},
		{"rand-constant", "RAND:(USER_C)", "", false},
		{"rand-call", "RAND:(ABS(0))", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			main := fmt.Sprintf("@USER_F(ARG:0=GETNUM(ITEMPRICE,\"\",++USER_X),ARG:1=%s)\nRETURN\n@USER_CHECK(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n", tc.term)
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"emuera.config": tc.config, "global.erh": "#DIM USER_X=0\n#DIM CONST USER_C=0\n", "main.erb": main})
			if !hasDefaultErrorAt(result, 1, "") {
				t.Fatalf("missing invalid header: %#v", result.Candidates)
			}
			if got := hasDefaultErrorAt(result, 3, "division or remainder by zero"); got == tc.constructionFailure {
				t.Fatalf("later fault = %t: %#v", got, result.Candidates)
			}
		})
	}
}

func TestFormattedHeaderConstruction(t *testing.T) {
	for _, tc := range []struct {
		name, expression, config string
		invalid, laterFault      bool
	}{
		{"upper", `@"{0,1,LEFT}"`, "", false, true},
		{"lower", `@"{0,1,left}"`, "", false, true},
		{"sensitive", `@"{0,1,left}"`, "Ignore case:NO\n", true, false},
		{"bad-alignment", `@"{0,1,BAD}"`, "", true, false},
		{"extra-field", `@"{0,1,LEFT,0}"`, "", true, false},
		{"string-condition", `@"\@"x"?x#y\@"`, "", true, false},
		{"nested-string-condition", `@"{STRLENS(@"\@"x"?x#y\@")}"`, "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			main := fmt.Sprintf("@USER_F(ARG:0=GETNUM(ITEMPRICE,\"\",++USER_X),ARGS:1=%s)\nRETURN\n@USER_CHECK(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n", tc.expression)
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"emuera.config": tc.config, "global.erh": "#DIM USER_X=0\n", "main.erb": main})
			if got := hasDefaultErrorAt(result, 1, ""); got != tc.invalid {
				t.Fatalf("header error = %t: %#v", got, result.Candidates)
			}
			if got := hasDefaultErrorAt(result, 3, "division or remainder by zero"); got != tc.laterFault {
				t.Fatalf("later fault = %t: %#v", got, result.Candidates)
			}
		})
	}
}
