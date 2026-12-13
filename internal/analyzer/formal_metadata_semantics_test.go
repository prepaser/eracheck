package analyzer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFormalMetadataRestructureAffectsLaterDefaults(t *testing.T) {
	for _, test := range []struct {
		effect, divisor string
		fault           bool
	}{
		{"++USER_X", "USER_X", false},
		{"0", "USER_X", true},
		{"++USER_X", "USER_X-1", true},
	} {
		t.Run(test.effect+"/"+test.divisor, func(t *testing.T) {
			root := t.TempDir()
			for name, source := range map[string]string{
				"global.erh": "#DIM USER_X = 0\n",
				"main.erb":   "@F(ARG:(1+GETNUM(ITEMPRICE,\"\"," + test.effect + ")),ARG:1=GETNUM(ITEMPRICE,\"\",1/(" + test.divisor + ")))\nRETURN\n@MAIN\nRETURN\n",
			} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0600); err != nil {
					t.Fatal(err)
				}
			}
			for _, level := range []string{"light", "full"} {
				result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", AnalysisLevel: level})
				if err != nil {
					t.Fatal(err)
				}
				fault := false
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA176" && strings.Contains(diagnostic.Message, "subscript must be a compile-time constant") {
						t.Fatalf("%s: valid metadata call rejected: %+v", level, result.Diagnostics)
					}
					if diagnostic.Code == "ERA176" && strings.Contains(diagnostic.Message, "division or remainder by zero") {
						fault = true
					}
				}
				if fault != test.fault {
					t.Fatalf("%s: fault=%t, want %t: %+v", level, fault, test.fault, result.Diagnostics)
				}
			}
		})
	}
}

func TestConstIncrementsAndUnarySyntaxRespectRawStrings(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM CONST USER_C=0\n#DIM USER_X\n#DIMS USER_S\nPRINTV USER_C++\nUSER_X = -+1\nUSER_S = TOSTR(++USER_C)\nUSER_S '= TOSTR(++USER_C)\nPRINTS @\"{-+USER_X}\"\nPRINTS @\"{-(+USER_X)}\"\nIF -+1\nENDIF\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	counts := map[int]map[string]int{}
	for _, diagnostic := range result.Diagnostics {
		if counts[diagnostic.Line] == nil {
			counts[diagnostic.Line] = map[string]int{}
		}
		counts[diagnostic.Line][diagnostic.Code]++
	}
	for _, line := range []int{5, 8} {
		if counts[line]["ERA156"] != 1 {
			t.Errorf("line %d: expected one CONST diagnostic: %+v", line, result.Diagnostics)
		}
	}
	for _, line := range []int{6, 9, 11} {
		if counts[line]["ERA159"] != 1 {
			t.Errorf("line %d: expected one syntax diagnostic: %+v", line, result.Diagnostics)
		}
	}
	for _, line := range []int{7, 10} {
		if counts[line]["ERA156"] != 0 || counts[line]["ERA159"] != 0 {
			t.Errorf("line %d: unexpected diagnostic: %+v", line, result.Diagnostics)
		}
	}
}

func TestConstIncrementIsRejectedBeforeRuntimeDivision(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM CONST USER_C = 0\nPRINTV 1/(USER_C++)\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA156" && diagnostic.Line == 3 {
			found = true
		}
		if diagnostic.Code == "ERA146" && diagnostic.Line == 3 {
			t.Fatalf("runtime division was reported after invalid CONST increment: %+v", result.Diagnostics)
		}
	}
	if !found {
		t.Fatalf("missing CONST diagnostic: %+v", result.Diagnostics)
	}
}

func TestDebugFormattedConstConstructionFollowsDebugSetting(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM CONST USER_C = 0\nDEBUGPRINTFORM \\@0?{++USER_C}#ok\\@\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	for _, debug := range []bool{false, true} {
		result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", Debug: debug, DebugSet: true})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, diagnostic := range result.Diagnostics {
			found = found || diagnostic.Code == "ERA156" && diagnostic.Line == 3 && strings.Contains(diagnostic.Message, "CONST")
		}
		if found != debug {
			t.Errorf("debug=%t: CONST diagnostic=%t: %+v", debug, found, result.Diagnostics)
		}
	}
}

func TestInvalidHeaderConstructionDoesNotEvaluateLaterDefaults(t *testing.T) {
	for _, first := range []string{"++USER_C", "-+USER_X"} {
		t.Run(first, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{
				"global.erh": "#DIM CONST USER_C=0\n#DIM USER_X=0\n",
				"main.erb":   "@F(ARG:0=" + first + ",ARG:1=GETNUM(ITEMPRICE,\"\",1/USER_X))\nRETURN\n@MAIN\nRETURN\n",
			}
			for name, source := range files {
				if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0600); err != nil {
					t.Fatal(err)
				}
			}
			for _, level := range []string{"light", "full"} {
				result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", AnalysisLevel: level})
				if err != nil {
					t.Fatal(err)
				}
				invalid := false
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA176" && (strings.Contains(diagnostic.Message, "CONST") || strings.Contains(diagnostic.Message, "consecutive unary")) {
						invalid = true
					}
					if diagnostic.Code == "ERA176" && strings.Contains(diagnostic.Message, "division or remainder by zero") {
						t.Fatalf("%s: unreached default reported: %+v", level, result.Diagnostics)
					}
				}
				if !invalid {
					t.Fatalf("%s: missing invalid construction diagnostic: %+v", level, result.Diagnostics)
				}
			}
		})
	}
}

func TestFormalMetadataReferenceIdentityCanBeMutable(t *testing.T) {
	root := t.TempDir()
	for name, source := range map[string]string{
		"global.erh": "#DIM USER_ARRAY, 3\n",
		"main.erb":   "@F(ARG:(1+GETNUM(USER_ARRAY,\"\")))\nRETURN\n@MAIN\nRETURN\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, level := range []string{"light", "full"} {
		result, err := AnalyzeWithOptions(root, Options{Engine: "emuera-em", AnalysisLevel: level})
		if err != nil {
			t.Fatal(err)
		}
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA176" && diagnostic.Line == 1 {
				t.Fatalf("%s: mutable reference identity was rejected: %+v", level, result.Diagnostics)
			}
		}
	}
}
