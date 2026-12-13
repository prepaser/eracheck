package integration

import (
	"strings"
	"testing"
)

func TestMetadataRuntimeCallArguments(t *testing.T) {
	for _, test := range []struct {
		name, expression string
		fault            bool
	}{
		{"regex compile failure", `REGEXPMATCH("x","(",1/0)`, false},
		{"regex output flag", `REGEXPMATCH("x",".",1/0)`, true},
		{"regex numeric output", `REGEXPMATCH("x",".",USER_X:(1/0),USER_TEXT)`, true},
		{"regex array identity", `REGEXPMATCH("x",".",USER_X,USER_TEXT:(1/0))`, false},
		{"replacement compile failure", `STRLENS(REPLACE("x","(",TOSTR(1/0)))`, false},
		{"replacement value", `STRLENS(REPLACE("x",".",TOSTR(1/0)))`, true},
		{"replacement input selector", `STRLENS(REPLACE(USER_TEXT:(1/0),".",USER_TEXT,1))`, true},
		{"replacement pattern selector", `STRLENS(REPLACE("x",USER_TEXT:(1/0),USER_TEXT,1))`, true},
		{"replacement array identity", `STRLENS(REPLACE("x",".",USER_TEXT:(1/0),1))`, false},
		{"replacement literal mode", `STRLENS(REPLACE("x","(",TOSTR(1/0),4294967298))`, true},
		{"replacement literal mode after mutation", `STRLENS(REPLACE(TOSTR(++USER_X),"(",TOSTR(1/0),2))`, true},
		{"replacement narrowed reference mode", `STRLENS(REPLACE("x",".",USER_TEXT:(1/0),4294967297))`, false},
		{"empty XML numeric selector", `XML_GET("<root/>","/missing",1/0)`, true},
		{"empty XML style", `XML_GET("<root/>","/missing",1,1/0)`, true},
		{"XML numeric array selector", `XML_GET("<root/>","/missing",USER_X:(1/0))`, true},
		{"XML array identity", `XML_GET("<root/>","/missing",USER_TEXT:(1/0))`, false},
		{"invalid XML skips output", `XML_GET("<root>","/missing",1/0)`, false},
		{"invalid path skips output", `XML_GET("<root/>","/p:missing",1/0)`, false},
		{"absent XML skips path", `XML_GET(9123,"/missing"+TOSTR(1/0),1)`, false},
		{"XML style before selector", `XML_GET("<root/>","/missing",1/USER_X,++USER_X)`, false},
		{"nonempty XML style before selector", `XML_GET("<root/>","/root",1/USER_X,++USER_X)`, false},
	} {
		for _, context := range []string{"declaration", "header"} {
			t.Run(test.name+"/"+context, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_N = GETNUM(ITEMPRICE,\"KEY\"," + test.expression + ")\nRETURN\n"
				if context == "header" {
					source = "@F(ARG=GETNUM(ITEMPRICE,\"KEY\"," + test.expression + "))\n#FUNCTION\nRETURNF ARG\n@MAIN\nRETURN\n"
				}
				result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
					"global.erh": "#DIM USER_X = 0\n#DIMS USER_TEXT,2 = \"a\",\"b\"\n",
					"main.erb":   source,
				})
				fault := false
				for _, candidate := range result.Candidates {
					if (candidate.Code == "ERA170" || candidate.Code == "ERA176") && strings.Contains(candidate.Message, "division or remainder by zero") {
						fault = true
					}
				}
				if fault != test.fault {
					t.Fatalf("arithmetic fault=%v, want %v: %+v", fault, test.fault, result.Candidates)
				}
				if test.name == "regex compile failure" && context == "header" && !hasDefaultErrorAt(result, 1, `invalid "REGEXPMATCH" call`) {
					t.Fatalf("invalid regex call was not rejected: %#v", result.Candidates)
				}
				if test.name == "regex array identity" && context == "header" && hasDefaultErrorAt(result, 1, "") {
					t.Fatalf("valid regex output reference was rejected: %#v", result.Candidates)
				}
			})
		}
	}
}
