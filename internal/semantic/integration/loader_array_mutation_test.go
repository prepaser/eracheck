package integration

import (
	"fmt"
	"testing"
)

func TestLoaderElementZeroSharesScalarState(t *testing.T) {
	for _, tc := range []struct {
		write, divisor string
		fault          bool
	}{
		{"++COUNT:0", "COUNT", false},
		{"++COUNT:0", "COUNT-1", true},
		{"++COUNT:1", "COUNT", true},
		{"++COUNT", "COUNT-1", true},
	} {
		source := fmt.Sprintf("@USER_A(ARG:0=GETNUM(ITEMPRICE,\"\",%s),ARG:1=GETNUM(ITEMPRICE,\"\",1/(%s)))\nRETURN\n@MAIN\nRETURN\n", tc.write, tc.divisor)
		result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"main.erb": source})
		if got := hasDefaultErrorAt(result, 1, "division or remainder by zero"); got != tc.fault {
			t.Fatalf("%s / %s: fault=%v want=%v: %#v", tc.write, tc.divisor, got, tc.fault, result.Candidates)
		}
	}
}

func TestLoaderArrayMutationFailureStopsLaterEffects(t *testing.T) {
	for _, tc := range []struct {
		index, divisor string
		fault          bool
	}{
		{"1", "USER_Y-1", false},
		{"1", "USER_Y", true},
		{"1", "USER_X-1", true},
		{"0", "USER_Y-1", true},
		{"0", "USER_Y", false},
		{"RAND(2)", "USER_Y-1", false},
		{"RAND(2)", "USER_Y", false},
		{"RAND(2)", "USER_X-1", true},
	} {
		source := fmt.Sprintf("@USER_F\n#DIM USER_P=GETNUM(ITEMPRICE,\"\",(++USER_X)+(++USER_ARR:%s)+(++USER_Y))\nRETURN\n@USER_G(ARG=GETNUM(ITEMPRICE,\"\",1/(%s)))\nRETURN\n@MAIN\nRETURN\n", tc.index, tc.divisor)
		result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_ARR,1=0\n#DIM USER_X=0\n#DIM USER_Y=0\n", "main.erb": source})
		if got := hasDefaultErrorAt(result, 4, "division or remainder by zero"); got != tc.fault {
			t.Fatalf("%s / %s: fault=%v want=%v: %#v", tc.index, tc.divisor, got, tc.fault, result.Candidates)
		}
	}
}

func TestPrivateLoaderElementZeroSharesGlobalState(t *testing.T) {
	for _, tc := range []struct {
		write, divisor string
		fault          bool
	}{
		{"++USER_X:0", "USER_X", false},
		{"++USER_X:0", "USER_X-1", true},
		{"++USER_X", "USER_X-1", true},
	} {
		source := fmt.Sprintf("@USER_F\n#DIM USER_P=GETNUM(ITEMPRICE,\"\",%s)\nRETURN\n@USER_G(ARG=GETNUM(ITEMPRICE,\"\",1/(%s)))\nRETURN\n@MAIN\nRETURN\n", tc.write, tc.divisor)
		result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
		if got := hasDefaultErrorAt(result, 4, "division or remainder by zero"); got != tc.fault {
			t.Fatalf("%s / %s: fault=%v want=%v: %#v", tc.write, tc.divisor, got, tc.fault, result.Candidates)
		}
	}
}

func TestHeaderLoaderElementZeroSharesGlobalState(t *testing.T) {
	for _, tc := range []struct {
		write, divisor string
		fault          bool
	}{
		{"++USER_X:0", "USER_X", false},
		{"++USER_X:0", "USER_X-1", true},
		{"++USER_X", "USER_X-1", true},
	} {
		source := fmt.Sprintf("@USER_A(ARG:0=GETNUM(ITEMPRICE,\"\",%s),ARG:1=GETNUM(ITEMPRICE,\"\",1/(%s)))\nRETURN\n@MAIN\nRETURN\n", tc.write, tc.divisor)
		result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_X=0\n", "main.erb": source})
		if hasDefaultErrorAt(result, 1, "not a compile-time term") {
			t.Fatalf("%s: default rejected as nonconstant: %#v", tc.write, result.Candidates)
		}
		if got := hasDefaultErrorAt(result, 1, "division or remainder by zero"); got != tc.fault {
			t.Fatalf("%s / %s: fault=%v want=%v: %#v", tc.write, tc.divisor, got, tc.fault, result.Candidates)
		}
	}
}

func TestNamedLoaderSelectorFailureStopsLaterEffects(t *testing.T) {
	for _, tc := range []struct {
		index string
		fault bool
	}{{"1", false}, {"0", true}} {
		source := fmt.Sprintf("@USER_F\n#DIM USER_P=GETNUM(ITEMPRICE,\"\",(++USER_X)+SETVAR(\"USER_A:(++USER_B:%s)\",1)+(++USER_Y))\nRETURN\n@USER_G(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_Y-1)))\nRETURN\n@MAIN\nRETURN\n", tc.index)
		result := analyzeSemanticFiles(t, "emuera-em", map[string]string{"global.erh": "#DIM USER_A,2\n#DIM USER_B,1\n#DIM USER_X=0\n#DIM USER_Y=0\n", "main.erb": source})
		if got := hasDefaultErrorAt(result, 4, "division or remainder by zero"); got != tc.fault {
			t.Fatalf("%s: fault=%v want=%v: %#v", tc.index, got, tc.fault, result.Candidates)
		}
	}
}
