package integration

import (
	"fmt"
	"testing"
)

func TestHeaderConstructionAndReductionFrontiers(t *testing.T) {
	cases := []struct {
		name, middle, declaration            string
		headerFault, prefixFault, laterFault bool
	}{
		{"global", "USER_G=1", "", false, true, false},
		{"ref", "USER_A=1", "#DIM REF USER_A\n", false, true, false},
		{"private", "USER_A=1", "#DIM USER_A\n", false, true, true},
		{"const", "USER_C", "", false, true, false},
		{"missing", "USER_MISSING", "", true, false, false},
		{"missing-default", "ARG:1=USER_MISSING", "", true, false, false},
		{"rank", "ARG:1:0=1", "", true, false, false},
		{"rank-missing", "ARG:1=DA:0", "", true, false, false},
		{"rank-missing-chara", "ARG:1=CDFLAG:0:0", "", true, false, false},
		{"system-const", "ARG:1=++ITEMPRICE:0", "", true, false, false},
		{"system-string", "ARG:1=ITEMNAME:0+1", "", true, false, false},
		{"character-string", "ARG:1=NAME:0+1", "", true, false, false},
		{"formatted-operator", `ARGS:1=@"{NAME:0+1}"`, "", true, false, false},
		{"formatted-valid", `ARGS:1=@"{ITEMPRICE:0}"`, "", false, true, true},
		{"valid", "ARG:1=1", "", false, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			main := fmt.Sprintf("@USER_F(ARG:0=GETNUM(ITEMPRICE,\"\",++USER_X),%s,ARG:2=GETNUM(ITEMPRICE,\"\",++USER_Y))\n%sRETURN\n@USER_PREFIX(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n@USER_LATER(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_Y-1)))\nRETURN\n", tc.middle, tc.declaration)
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X\n#DIM USER_Y\n#DIM USER_G\n#DIM CONST USER_C=1\n", "main.erb": main})
			prefix, later := 3, 5
			if tc.declaration != "" {
				prefix++
				later++
			}
			if got := hasDefaultErrorAt(result, prefix, "division or remainder by zero"); got != tc.prefixFault {
				t.Errorf("prefix fault = %t: %#v", got, result.Candidates)
			}
			if got := hasDefaultErrorAt(result, later, "division or remainder by zero"); got != tc.laterFault {
				t.Errorf("later fault = %t: %#v", got, result.Candidates)
			}
			if got := hasDefaultErrorAt(result, 1, ""); got != tc.headerFault {
				t.Errorf("header fault = %t: %#v", got, result.Candidates)
			}
		})
	}
}

func TestRejectedDefaultKeepsCurrentEffects(t *testing.T) {
	main := "@USER_F(ARG:0=GETNUM(ITEMPRICE,\"\",++USER_X),USER_G=GETNUM(ITEMPRICE,\"\",++USER_Z),ARG:2=GETNUM(ITEMPRICE,\"\",++USER_Y))\nRETURN\n@USER_CHECK(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_Z-1)))\nRETURN\n@USER_LATER(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_Y-1)))\nRETURN\n"
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X\n#DIM USER_Y\n#DIM USER_Z\n#DIM USER_G\n", "main.erb": main})
	if !hasDefaultErrorAt(result, 3, "division or remainder by zero") || hasDefaultErrorAt(result, 5, "division or remainder by zero") {
		t.Fatalf("incorrect reached effects: %#v", result.Candidates)
	}
}

func TestHeaderFoldFaultStopsLaterDefaults(t *testing.T) {
	for _, tc := range []struct {
		suffix string
		fault  bool
	}{{"/0", true}, {"%0", true}, {"/1", false}, {"%1", false}} {
		t.Run(tc.suffix, func(t *testing.T) {
			main := "@USER_F(ARG:0=GETNUM(ITEMPRICE,\"\",++USER_X)" + tc.suffix + ",ARG:1=GETNUM(ITEMPRICE,\"\",++USER_Y))\nRETURN\n@USER_PREFIX(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n@USER_LATER(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_Y-1)))\nRETURN\n"
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X\n#DIM USER_Y\n", "main.erb": main})
			if got := hasDefaultErrorAt(result, 1, "division or remainder by zero"); got != tc.fault {
				t.Errorf("header fault = %t: %#v", got, result.Candidates)
			}
			if !hasDefaultErrorAt(result, 3, "division or remainder by zero") {
				t.Errorf("missing prefix fault: %#v", result.Candidates)
			}
			if got := hasDefaultErrorAt(result, 5, "division or remainder by zero"); got == tc.fault {
				t.Errorf("later fault = %t: %#v", got, result.Candidates)
			}
		})
	}
}
