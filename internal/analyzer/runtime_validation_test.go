package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRuntimeValidationPreservesParsingAndSkipsExcludedCalls(t *testing.T) {
	cases := []struct {
		expression string
		errors     int
	}{
		{"0 && RAND(0)", 0},
		{"1 || RAND(0)", 0},
		{"0 !& RAND(0)", 0},
		{"1 !| RAND(0)", 0},
		{"1 ? 1 # RAND(0)", 0},
		{"0 ? RAND(0) # 1", 0},
		{"(0 && RAND(0)) || RAND(0)", 1},
		{"FLAG:0 && RAND(0)", 1},
		{"0 && RAND(\"bad\")", 1},
		{"0 && GETBIT(0, 64)", 1},
		{"0 && GETBIT(FLAG:0, 64)", 0},
		{"0 && SQRT(-1)", 1},
		{"0 && STRCOUNT(LOCALS, \"(\")", 0},
		{"0 && STRCOUNT(\"text\", \"(\")", 1},
		{"GCLEAR(-1, RAND(0))", 1},
	}
	for _, level := range []string{"light", "full"} {
		for _, test := range cases {
			t.Run(level+"/"+test.expression, func(t *testing.T) {
				root := t.TempDir()
				path := filepath.Join(root, "main.ERB")
				if err := os.WriteFile(path, []byte("@MAIN\nIF "+test.expression+"\nENDIF\nRETURN\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				result, err := AnalyzeWithOptions(path, Options{AnalysisLevel: level})
				if err != nil {
					t.Fatal(err)
				}
				var errors int
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Severity != Error {
						continue
					}
					if diagnostic.Code != "ERA178" || diagnostic.Line != 2 {
						t.Fatalf("unexpected error: %#v", result.Diagnostics)
					}
					errors++
				}
				if errors != test.errors {
					t.Fatalf("runtime errors=%d want=%d: %#v", errors, test.errors, result.Diagnostics)
				}
			})
		}
	}
}

func TestLoadReductionPreservesMetadataSelectorPhase(t *testing.T) {
	for _, mode := range []string{"NO", "YES"} {
		for _, test := range []struct {
			name, value string
			fault       bool
		}{
			{"ordinary-selector", `TOSTR(RAND:(1/0))`, true},
			{"nonzero-selector", `TOSTR(RAND:1)`, false},
			{"runtime-only-selector", `TOSTR(RAND:(USER_N/0))`, false},
			{"nonconstant-metadata-key", `TOSTR(GETNUM(ITEMPRICE,USER_S,RAND:(1/0)))`, false},
			{"constant-metadata-key", `TOSTR(GETNUM(ITEMPRICE,"KEY",RAND:(1/0)))`, true},
			{"nonconstant-metadata-index", `ERDNAME(ITEMPRICE,USER_N,RAND:(1/0))`, false},
			{"constant-metadata-index", `ERDNAME(ITEMPRICE,1,RAND:(1/0))`, true},
		} {
			t.Run(mode+"/"+test.name, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_N\n#DIMS USER_S\nUSER_N = MAP_SET(\"missing\",\"k\"," + test.value + ")\nRETURN\n"
				result := analyzeFixture(t, map[string]string{
					facadeTestFile:  source,
					"emuera.config": "Reduce argument on load:" + mode + "\n",
				}, Options{Engine: "emuera-em", World: "closed"})
				found := false
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA146" && diagnostic.Line == 4 {
						found = true
					} else if diagnostic.Severity == Error {
						t.Fatalf("invalid phase fixture: %+v", result.Diagnostics)
					}
				}
				if found != test.fault {
					t.Fatalf("load selector fault = %v, want %v: %+v", found, test.fault, result.Diagnostics)
				}
			})
		}
	}
}

func TestLoadReductionRequiresKnownMetadataReference(t *testing.T) {
	for _, test := range []struct {
		name string
		want bool
	}{
		{"ITEMPRICE", true},
		{"USER_A", true},
		{"USER_MISSING", false},
		{"RAND", false},
		{"CHARANUM", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeFixture(t, map[string]string{
				facadeTestFile:  "@MAIN\n#DIM USER_N\n#DIM USER_A,5\nUSER_N = MAP_SET(\"missing\",\"k\",TOSTR(GETNUM(" + test.name + ",\"KEY\",RAND:(1/0))))\nRETURN\n",
				"emuera.config": "Reduce argument on load:YES\n",
			}, Options{Engine: "emuera-em", World: "closed"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					found = true
				}
			}
			if found != test.want {
				t.Fatalf("load selector fault = %v, want %v: %+v", found, test.want, result.Diagnostics)
			}
		})
	}
}

func TestLoadReductionSelectorInUnreachableStatement(t *testing.T) {
	for _, mode := range []string{"NO", "YES"} {
		t.Run(mode, func(t *testing.T) {
			result := analyzeFixture(t, map[string]string{
				facadeTestFile:  "@MAIN\n#DIM USER_N\nIF 0\nUSER_N = MAP_SET(\"missing\",\"k\",TOSTR(RAND:(1/0)))\nENDIF\nRETURN\n",
				"emuera.config": "Reduce argument on load:" + mode + "\n",
			}, Options{Engine: "emuera-em", World: "closed"})
			found := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" && diagnostic.Line == 4 {
					found = true
				} else if diagnostic.Severity == Error {
					t.Fatalf("invalid phase fixture: %+v", result.Diagnostics)
				}
			}
			if found != (mode == "YES") {
				t.Fatalf("load selector fault = %v: %+v", found, result.Diagnostics)
			}
		})
	}
}

func TestLoadReductionLeavesMutableDivisionUnfolded(t *testing.T) {
	result := analyzeFixture(t, map[string]string{
		facadeTestFile:  "@MAIN\n#DIM USER_X\nIF 0\nPRINTV USER_X/0+SQRT(-1)\nENDIF\nRETURN\n",
		"emuera.config": "ReduceArgumentOnLoad:YES\n",
	}, Options{Engine: "emuera-1824", World: "closed"})
	found := false
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" {
			t.Fatalf("mutable division was treated as a load-time fault: %+v", result.Diagnostics)
		}
		if diagnostic.Code == "ERA178" && diagnostic.Line == 4 {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing load-time SQRT fault: %+v", result.Diagnostics)
	}
}

func TestRuntimeValidationUsesCertifiedCFGExclusion(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "main.ERB")
	if err := os.WriteFile(path, []byte("@MAIN\nIF 0\nIF RAND(0)\nENDIF\nENDIF\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(path, Options{AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	if result.Errors != 0 {
		t.Fatalf("unreachable runtime validation: %#v", result.Diagnostics)
	}
}

func TestLoadReductionKeepsFoldFailuresInUnreachableStatements(t *testing.T) {
	for _, reduction := range []string{"NO", "ONCE", "YES"} {
		t.Run(reduction, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "main.ERB")
			if err := os.WriteFile(path, []byte("@MAIN\nIF 0\nIF SQRT(-1)\nENDIF\nENDIF\nRETURN\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("\ufeffロード時に引数を解析する:"+reduction+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := AnalyzeWithOptions(path, Options{AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if reduction == "YES" {
				want = 1
			}
			if result.Errors != want {
				t.Fatalf("errors=%d want=%d: %#v", result.Errors, want, result.Diagnostics)
			}
		})
	}
}
