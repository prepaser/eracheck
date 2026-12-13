package integration

import (
	"fmt"
	"strings"
	"testing"
)

func TestConstantStringSelectorsInDefaults(t *testing.T) {
	for _, expression := range []string{
		`"K"*2`, `2*"K"`, `"K"+"K"`, `TOUPPER("kk")`, `SUBSTRINGU("KK!",0,2)`, `CHARATU("K!",0)`, `USER_S`,
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(expression+"/"+engine, func(t *testing.T) {
				result := analyzeSemanticFiles(t, engine, map[string]string{
					"CSV/Item.csv":    "0,KK,10\n1,K,20\n",
					"ERB/globals.erh": `#DIMS CONST USER_S="K"*2` + "\n",
					"ERB/main.erb":    fmt.Sprintf("@F(ARG=ITEMPRICE:(%s))\nRETURN\n", expression),
				})
				if hasDefaultErrorAt(result, 1, "") {
					t.Fatalf("valid selector %s: %#v", expression, result.Candidates)
				}
			})
		}
	}
}

func TestUnknownStringSelectorDoesNotEstablishInvalidDefault(t *testing.T) {
	for _, expression := range []string{`TOUPPER("i")`, `SUBSTRINGU("é",0,1)`, `"` + strings.Repeat("K", 110) + `"*9999`} {
		result := analyzeSemanticFiles(t, "common", map[string]string{
			"CSV/Item.csv": "0,KK,10\n",
			"ERB/main.erb": fmt.Sprintf("@F(ARG=ITEMPRICE:(%s))\nRETURN\n", expression),
		})
		if hasDefaultErrorAt(result, 1, "") {
			t.Fatalf("uncertain selector %s was rejected: %#v", expression, result.Candidates)
		}
	}
}

func TestStringSelectorAllowsLaterDefaultEffects(t *testing.T) {
	for _, expression := range []string{`"K"*2`, `2*"K"`, `TOUPPER("kk")`, `SUBSTRINGU("KK!",0,2)`, `USER_S`} {
		result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
			"CSV/Item.csv":    "0,KK,10\n",
			"ERB/globals.erh": "#DIM GLOBAL USER_X=0\n#DIMS CONST USER_S=\"K\"*2\n",
			"ERB/main.erb":    fmt.Sprintf("@FIRST(ARG=ITEMPRICE:(%s),ARG:1=GETNUM(ITEMPRICE,\"\",++USER_X))\nRETURN\n@CHECK(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n", expression),
		})
		if !hasDefaultErrorAt(result, 3, "division or remainder by zero") {
			t.Errorf("selector %s did not preserve subsequent default effects: %#v", expression, result.Candidates)
		}
	}
}

func TestMissingRepeatedStringSelectorInDefault(t *testing.T) {
	for _, expression := range []string{`"K"*3`, `"K"*(-1)`, `"K"*10000`, `TOUPPER("zz")`} {
		result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
			"CSV/Item.csv": "0,KK,10\n",
			"ERB/main.erb": fmt.Sprintf("@F(ARG=ITEMPRICE:(%s))\nRETURN\n", expression),
		})
		if !hasDefaultErrorAt(result, 1, "") {
			t.Fatalf("invalid selector %s was accepted: %#v", expression, result.Candidates)
		}
	}
}
