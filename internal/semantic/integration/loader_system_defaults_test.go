package integration

import (
	"fmt"
	"testing"
)

func TestHeaderSystemStartupValues(t *testing.T) {
	for _, test := range []struct {
		name, expression, config string
		fault                    bool
	}{
		{"target nonzero", "1/TARGET", "", false},
		{"target exact", "1/(TARGET-1)", "", true},
		{"assistant exact", "1/(ASSI+1)", "", true},
		{"ejac nonzero", "1/EJAC", "", false},
		{"day zero", "1/DAY", "", true},
		{"last load", "1/(LASTLOAD_NO+1)", "", true},
		{"last version", "1/(LASTLOAD_VERSION+1)", "", true},
		{"default pband", "1/(PBAND-4)", "", true},
		{"general config ignores pband", "1/(PBAND-7)", "Default PBAND:7\n", false},
		{"ambient line count", "1/LINECOUNT", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			files := map[string]string{"main.erb": fmt.Sprintf("@FIRST(ARG=GETNUM(ITEMPRICE,\"\",%s))\nRETURN\n@MAIN\nRETURN\n", test.expression)}
			if test.config != "" {
				files["emuera.config"] = test.config
			}
			result := analyzeSemanticFiles(t, "emuera-em", files)
			if got := hasDefaultErrorAt(result, 1, "division or remainder by zero"); got != test.fault {
				t.Fatalf("fault=%v, want %v: %#v", got, test.fault, result.Candidates)
			}
		})
	}
}

func TestPBANDUsesReplaceFile(t *testing.T) {
	for _, test := range []struct {
		name, config, expression string
		fault                    bool
	}{
		{"replace value", "", "1/(PBAND-7)", true},
		{"replace replaces default", "", "1/(PBAND-4)", false},
		{"disabled replace", "Use _Replace.csv file:NO\n", "1/(PBAND-4)", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			files := map[string]string{
				"CSV/_Replace.csv": "\ufeffPBANDの初期値,7\n",
				"main.erb":         fmt.Sprintf("@FIRST(ARG=GETNUM(ITEMPRICE,\"\",%s))\nRETURN\n@MAIN\nRETURN\n", test.expression),
			}
			if test.config != "" {
				files["emuera.config"] = test.config
			}
			result := analyzeSemanticFiles(t, "emuera-em", files)
			if got := hasDefaultErrorAt(result, 1, "division or remainder by zero"); got != test.fault {
				t.Fatalf("fault=%v, want %v: %#v", got, test.fault, result.Candidates)
			}
		})
	}
}

func TestGlobalInitializerMutationUsesSystemStartupValue(t *testing.T) {
	result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
		"global.erh": "#DIM USER_A=GETNUM(ITEMPRICE,\"\",++TARGET)\n",
		"main.erb":   "@FIRST(ARG=GETNUM(ITEMPRICE,\"\",1/(TARGET-1)))\nRETURN\n@MAIN\nRETURN\n",
	})
	if hasDefaultErrorAt(result, 1, "division or remainder by zero") {
		t.Fatalf("TARGET mutation used the wrong startup value: %#v", result.Candidates)
	}
}

func TestPrivateInitializerEffectsPrecedeHeaderDefaults(t *testing.T) {
	for _, test := range []struct {
		name, initial, expression string
		reverse, fault            bool
	}{
		{"increment", "0", "++USER_X", false, false},
		{"unchanged", "0", "USER_X+1", false, true},
		{"decrement", "1", "--USER_X", false, true},
		{"unchanged one", "1", "USER_X+1", false, false},
		{"earlier header", "0", "++USER_X", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			private := fmt.Sprintf("@PRIVATE\n#DIM USER_PRIVATE=GETNUM(ITEMPRICE,\"\",%s)\nRETURN\n", test.expression)
			header := "@CHECK(ARG=GETNUM(ITEMPRICE,\"\",1/USER_X))\nRETURN\n"
			source := private + header
			line := 4
			if test.reverse {
				source = header + private
				line = 1
			}
			result := analyzeSemanticFiles(t, "emuera-em", map[string]string{
				"global.erh": "#DIM USER_X=" + test.initial + "\n",
				"main.erb":   source + "@MAIN\nRETURN\n",
			})
			if got := hasDefaultErrorAt(result, line, "division or remainder by zero"); got != test.fault {
				t.Fatalf("fault=%v, want %v: %#v", got, test.fault, result.Candidates)
			}
		})
	}
}
