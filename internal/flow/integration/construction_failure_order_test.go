package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestConstructionFailureOrder(t *testing.T) {
	cases := []struct{ expression, expected string }{
		{`SQRT(-1),GETBIT(1,64)`, "SQRT"},
		{`SQRT(-1),GETBIT(USER_X,64)`, "SQRT"},
		{`1/0,SQRT(-1)`, "ERA146"},
		{`1/USER_Z,SQRT(-1)`, "SQRT"},
		{`1/USER_Z,SQRT(1)`, "ERA146"},
		{`SQRT(-1),1/0`, "SQRT"},
		{`UNICODEBYTE(""),1/0`, "UNICODEBYTE"},
		{`UNICODEBYTE(""),SQRT(-1)`, "UNICODEBYTE"},
		{`TOSTR(1,"Q"),1/0`, "TOSTR"},
		{`TOSTR(1,"D2"),1/0`, "ERA146"},
		{`SQRT(-1)+LOG(0)`, "SQRT"},
		{`SQRT(-1)+1/0`, "SQRT"},
		{`SQRT(-1),TOSTR(1/0)`, "SQRT"},
		{`CONVERT(UNICODEBYTE(""),3)`, "UNICODEBYTE"},
		{`COLOR_FROMRGB(UNICODEBYTE(""),256,0)`, "UNICODEBYTE"},
		{`CONVERT(1/0,3)`, "ERA146"},
		{`CONVERT(1,3)`, "CONVERT"},
		{`COLOR_FROMRGB(1/0,256,0)`, "ERA146"},
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range cases {
			t.Run(engine+"/"+tc.expression, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), 0o600)
				source := "@MAIN\n#DIM USER_Z\n#DIM USER_X\nUSER_Z=0\nUSER_X=1\nPRINTV " + tc.expression + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				var diagnostics []string
				for _, d := range result.Diagnostics {
					if d.Line == 6 && (d.Code == "ERA146" || d.Code == "ERA178") {
						diagnostics = append(diagnostics, d.Code+":"+d.Message)
					}
				}
				expected := tc.expected
				if engine == "emuera-1824" && (tc.expression == `SQRT(-1),GETBIT(1,64)` || tc.expression == `SQRT(-1),GETBIT(USER_X,64)`) {
					expected = "GETBIT"
				}
				if engine == "common" && (tc.expression == `SQRT(-1),GETBIT(1,64)` || tc.expression == `SQRT(-1),GETBIT(USER_X,64)`) {
					if len(diagnostics) != 0 {
						t.Fatalf("different engine failures must remain unknown: %+v", result.Diagnostics)
					}
					return
				}
				if len(diagnostics) != 1 || !strings.Contains(diagnostics[0], expected) {
					t.Fatalf("want %s alone, got %+v", expected, result.Diagnostics)
				}
			})
		}
	}
}

func TestInvalidParentShapeStopsChildValueFailure(t *testing.T) {
	for _, tc := range []struct{ engine, invalid, valid string }{
		{"emuera-1824", `GETNUM(USER_A,TOSTR(UNICODEBYTE("")),0)`, `GETNUM(USER_A,TOSTR(UNICODEBYTE("")))`},
		{"emuera-em", `GETNUM(USER_A,TOSTR(UNICODEBYTE("")),0,0)`, `GETNUM(USER_A,TOSTR(UNICODEBYTE("")),0)`},
		{"common", `GETNUM(USER_A,TOSTR(UNICODEBYTE("")),0,0)`, `GETNUM(USER_A,TOSTR(UNICODEBYTE("")))`},
	} {
		t.Run(tc.engine, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), os.FileMode(0o600))
			source := "@MAIN\n#DIM USER_A,3\nSKIPDISP 1\nPRINTV " + tc.invalid + "\nPRINTV " + tc.valid + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: tc.engine, World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			var invalidShape, invalidChild, validChild bool
			for _, d := range result.Diagnostics {
				invalidShape = invalidShape || d.Line == 4 && d.Code == "ERA178" && strings.Contains(d.Message, "GETNUM")
				invalidChild = invalidChild || d.Line == 4 && d.Code == "ERA178" && strings.Contains(d.Message, "UNICODEBYTE")
				validChild = validChild || d.Line == 5 && d.Code == "ERA178" && strings.Contains(d.Message, "UNICODEBYTE")
			}
			if !invalidShape || invalidChild || !validChild {
				t.Fatalf("shape=%t invalid child=%t valid child=%t: %+v", invalidShape, invalidChild, validChild, result.Diagnostics)
			}
		})
	}
}

func TestLegacyGetbitValidationPrecedesExpressionEvaluation(t *testing.T) {
	for _, expression := range []string{`GETBIT(USER_X,64)/USER_Z`, `1/USER_Z+GETBIT(USER_X,64)`, `1/0+GETBIT(USER_X,64)`, `1/0,GETBIT(USER_X,64)`, `SQRT(-1),GETBIT(USER_X,64)`} {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), 0o600)
		source := "@MAIN\n#DIM USER_X\n#DIM USER_Z\nUSER_X=1\nUSER_Z=0\nPRINTV " + expression + "\nRETURN\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-1824", World: "closed", AnalysisLevel: "full"})
		if err != nil {
			t.Fatal(err)
		}
		if hasDiagnostic(result, "ERA146", 6) || !hasDiagnostic(result, "ERA178", 6) {
			t.Errorf("%s: %+v", expression, result.Diagnostics)
		}
	}
}

func TestLegacyGetbitValidationPrecedesSameExpressionReduction(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), 0o600)
	source := "@MAIN\n#DIM USER_X\nUSER_X=1\nPRINTV SQRT(-1)+GETBIT(USER_X,64)\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-1824", World: "closed", AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	var bit, sqrt bool
	for _, diagnostic := range result.Diagnostics {
		bit = bit || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "GETBIT")
		sqrt = sqrt || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "SQRT")
	}
	if !bit || sqrt {
		t.Fatalf("GETBIT=%t SQRT=%t: %+v", bit, sqrt, result.Diagnostics)
	}
}

func TestMethodShapePrecedesEarlierPrintOperandReduction(t *testing.T) {
	for _, tc := range []struct{ engine, call string }{
		{"emuera-1824", `GETNUM(USER_A,"KEY",0)`},
		{"emuera-em", `GETNUM(USER_A,"KEY",0,0)`},
		{"common", `GETNUM(USER_A,"KEY",0,0)`},
	} {
		t.Run(tc.engine, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), 0o600)
			source := "@MAIN\n#DIM USER_A,3\nPRINTV SQRT(-1)," + tc.call + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: tc.engine, World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			var shape, sqrt bool
			for _, diagnostic := range result.Diagnostics {
				shape = shape || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "GETNUM")
				sqrt = sqrt || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "SQRT")
			}
			if !shape || sqrt {
				t.Fatalf("shape=%t SQRT=%t: %+v", shape, sqrt, result.Diagnostics)
			}
		})
	}
}

func TestCommonDefersDivergentLegacyGetbitParse(t *testing.T) {
	for _, expression := range []string{`1/0,GETBIT(1,64)`, `1/0,GETBIT(USER_X,64)`, `1/USER_Z,GETBIT(USER_X,64)`, `1/USER_Z+GETBIT(USER_X,64)`, `SQRT(-1),GETBIT(USER_X,64)`} {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), 0o600)
		source := "@MAIN\n#DIM USER_X\n#DIM USER_Z\nUSER_X=1\nUSER_Z=0\nPRINTV " + expression + "\nRETURN\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", World: "closed", AnalysisLevel: "full"})
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range result.Diagnostics {
			if d.Line == 6 && (d.Code == "ERA146" || d.Code == "ERA178") {
				t.Errorf("%s: %+v", expression, result.Diagnostics)
			}
		}
	}
}

func TestCommonRetainsSharedGetbitFailure(t *testing.T) {
	for _, expression := range []string{`GETBIT(USER_X,64)`, `1/1,GETBIT(USER_X,64)`, `GETBIT(USER_X,64),1/USER_Z`, `GETBIT(USER_X,64)+1/USER_Z`} {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), 0o600)
		source := "@MAIN\n#DIM USER_X\n#DIM USER_Z\nUSER_X=1\nUSER_Z=0\nPRINTV " + expression + "\nRETURN\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", World: "closed", AnalysisLevel: "full"})
		if err != nil {
			t.Fatal(err)
		}
		bit, zero := false, false
		for _, d := range result.Diagnostics {
			bit = bit || d.Line == 6 && d.Code == "ERA178" && strings.Contains(d.Message, "GETBIT")
			zero = zero || d.Line == 6 && d.Code == "ERA146"
		}
		if !bit || zero {
			t.Errorf("%s: %+v", expression, result.Diagnostics)
		}
	}
}
