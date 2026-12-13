package integration

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestDataTableColumnNamesOutputBounds(t *testing.T) {
	for _, test := range []struct {
		name, setup string
		size        int
		want        bool
	}{
		{"missing", "", 1, false},
		{"fresh", "DT_CREATE \"d\"\n", 1, false},
		{"short", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",1\n", 1, true},
		{"named integer", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",\"int64\"\n", 1, true},
		{"named string", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",\"string\"\n", 1, true},
		{"parenthesized type", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",(1)\n", 1, true},
		{"invalid named type", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",\"long\"\n", 1, false},
		{"exact", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",1\n", 2, false},
		{"removed", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",1\nDT_COLUMN_REMOVE \"d\",\"label\"\n", 1, false},
		{"released", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",1\nDT_RELEASE \"d\"\n", 1, false},
		{"invalid add", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",0\n", 1, false},
		{"duplicate", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"LABEL\",1\nDT_COLUMN_ADD \"d\",\"label\",1\n", 2, false},
		{"two columns", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",1\nDT_COLUMN_ADD \"d\",\"other\",1\n", 2, true},
		{"clear rows", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",1\nDT_CLEAR \"d\"\n", 1, true},
		{"change case", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",1\nDT_NOCASE \"d\",0\n", 1, true},
		{"change unknown table case", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",1\nDT_NOCASE \"other\",1\n", 1, false},
		{"change known table case", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",1\nDT_RELEASE \"other\"\nDT_CREATE \"other\"\nDT_NOCASE \"other\",1\n", 1, true},
		{"query column", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",1\nDT_COLUMN_EXIST \"d\",\"label\"\n", 1, true},
		{"conditional addition", "DT_CREATE \"d\"\nIF ARG\nDT_COLUMN_ADD \"d\",\"label\",1\nENDIF\n", 1, false},
		{"distinct branches", "DT_CREATE \"d\"\nIF ARG\nDT_COLUMN_ADD \"d\",\"a\",1\nELSE\nDT_COLUMN_ADD \"d\",\"b\",1\nENDIF\nDT_COLUMN_ADD \"d\",\"c\",1\n", 2, true},
		{"possibly duplicate", "DT_CREATE \"d\"\nIF ARG\nDT_COLUMN_ADD \"d\",\"a\",1\nELSE\nDT_COLUMN_ADD \"d\",\"b\",1\nENDIF\nDT_COLUMN_ADD \"d\",\"a\",1\n", 2, false},
		{"unknown call", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",1\nCALL UNKNOWN\n", 1, false},
	} {
		for _, form := range []string{"command", "expression"} {
			for _, level := range []string{"light", "full"} {
				t.Run(test.name+"/"+form+"/"+level, func(t *testing.T) {
					dir := t.TempDir()
					command := "DT_COLUMN_NAMES \"d\",USER_OUT"
					if form == "expression" {
						command = "USER_N=DT_COLUMN_NAMES(\"d\",USER_OUT)"
					}
					source := "@MAIN\n#DIMS USER_OUT," + strconv.Itoa(test.size) + "\n#DIM USER_N\nDT_RELEASE \"d\"\n" + test.setup + command + "\nRETURN\n"
					mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", AnalysisLevel: level})
					if err != nil {
						t.Fatal(err)
					}
					line := 5 + strings.Count(test.setup, "\n")
					if got := hasDiagnostic(result, "ERA178", line); got != test.want {
						t.Fatalf("ERA178 = %v, want %v: %+v", got, test.want, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestDataTableColumnNamesReferenceConstruction(t *testing.T) {
	for _, test := range []struct {
		selector string
		want     bool
	}{
		{"", true},
		{":0", true},
		{":(1-1)", true},
		{":(1?0#1)", true},
		{":(1/USER_Z)", true},
		{":(USER_Z/0)", true},
		{":(USER_Z+(1/0))", false},
		{":(0&&(1/0))", false},
		{":(1?0#(1/0))", false},
		{":1", false},
		{":999", false},
		{":-1", false},
		{":(1/0)", false},
	} {
		for _, level := range []string{"light", "full"} {
			t.Run(test.selector+"/"+level, func(t *testing.T) {
				dir := t.TempDir()
				source := "@MAIN\n#DIMS USER_OUT,1\n#DIM USER_Z\nUSER_Z=0\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",1\nDT_COLUMN_NAMES \"d\",USER_OUT" + test.selector + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", AnalysisLevel: level})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA178", 8); got != test.want {
					t.Fatalf("ERA178 = %v, want %v: %+v", got, test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestDataTableNamedColumnTypeValidation(t *testing.T) {
	for _, test := range []struct {
		name, setup string
		want        bool
	}{
		{"valid int", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",\"int64\"\n", false},
		{"valid string", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",\"string\"\n", false},
		{"invalid", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",\"long\"\n", true},
		{"prior different column", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"first\",1\nDT_COLUMN_ADD \"d\",\"label\",\"long\"\n", true},
		{"prior same column", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"LABEL\",1\nDT_COLUMN_ADD \"d\",\"label\",\"long\"\n", false},
		{"parenthesized tail", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",\"long\",(1)\n", true},
		{"system tail", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",0,FLAG\n", true},
		{"case sensitive", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",\"INT64\"\n", true},
		{"missing", "DT_COLUMN_ADD \"d\",\"label\",\"long\"\n", false},
		{"existing id", "DT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"id\",\"long\"\n", false},
	} {
		for _, level := range []string{"light", "full"} {
			t.Run(test.name+"/"+level, func(t *testing.T) {
				dir := t.TempDir()
				source := "@MAIN\nDT_RELEASE \"d\"\n" + test.setup + "RETURN\n"
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", AnalysisLevel: level})
				if err != nil {
					t.Fatal(err)
				}
				line := 2 + strings.Count(test.setup, "\n")
				if got := hasDiagnostic(result, "ERA178", line); got != test.want {
					t.Fatalf("ERA178 = %v, want %v: %+v", got, test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestDataTableColumnNamesSystemOutput(t *testing.T) {
	for _, count := range []int{99, 100} {
		for _, output := range []string{"", ",", ",RESULTS", ",RESULTS:0", ",RESULTS:999", ",USER_OUT"} {
			for _, level := range []string{"light", "full"} {
				t.Run(strconv.Itoa(count)+output+level, func(t *testing.T) {
					dir := t.TempDir()
					for _, name := range []string{"CSV", "ERB"} {
						if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
							t.Fatal(err)
						}
					}
					mustWriteFile(t, filepath.Join(dir, "CSV", "VariableSize.csv"), []byte("RESULTS,100\n"), 0o600)
					var source strings.Builder
					source.WriteString("@MAIN\n#DIMS USER_OUT,100\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\n")
					for i := range count {
						source.WriteString("DT_COLUMN_ADD \"d\",\"LABEL" + strconv.Itoa(i) + "\",1\n")
					}
					source.WriteString("DT_COLUMN_NAMES \"d\"" + output + "\nRETURN\n")
					mustWriteFile(t, filepath.Join(dir, "ERB", testMainFile), []byte(source.String()), 0o600)
					result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", AnalysisLevel: level})
					if err != nil {
						t.Fatal(err)
					}
					if got, want := hasDiagnostic(result, "ERA178", count+5), count == 100 && output != ",RESULTS:999"; got != want {
						t.Fatalf("ERA178 = %v, want %v: %+v", got, want, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestDataTableColumnTypeConstructionFrontier(t *testing.T) {
	for _, form := range []string{"command", "expression"} {
		for _, tail := range []struct {
			source string
			want   bool
		}{
			{"1/0", false},
			{"1/USER_Z", true},
		} {
			t.Run(form+tail.source, func(t *testing.T) {
				call := "DT_COLUMN_ADD \"d\",\"label\",0," + tail.source
				if form == "expression" {
					call = "USER_N=DT_COLUMN_ADD(\"d\",\"label\",0," + tail.source + ")"
				}
				source := "@MAIN\n#DIM USER_Z\n#DIM USER_N\nUSER_Z=0\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\n" + call + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
				if got := hasDiagnostic(result, "ERA178", 7); got != tail.want {
					t.Fatalf("ERA178 = %v, want %v: %+v", got, tail.want, result.Diagnostics)
				}
				if got := hasDiagnostic(result, "ERA146", 7); got == tail.want {
					t.Fatalf("ERA146 = %v, want %v: %+v", got, !tail.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestDataTableColumnTypeConstructibleTail(t *testing.T) {
	for _, test := range []struct {
		tail string
		want bool
	}{
		{"FLAG", true},
		{"USER_A:0", true},
		{"USER_A:1", true},
		{"USER_A:99", false},
		{"USER_A:(1/0)", false},
		{"USER_A:(1/USER_Z)", true},
		{"RAND:2", true},
		{"RAND:0", false},
		{"ABS(1)", true},
		{"ABS(USER_Z)", true},
		{"ABS(1/0)", false},
		{"LIMIT(1,0,2)", true},
		{"GETBIT(1,0)", true},
		{"GETBIT(1,64)", false},
	} {
		t.Run(test.tail, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_A,2\n#DIM USER_Z\nUSER_Z=0\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"label\",0," + test.tail + "\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
			got := false
			for _, diagnostic := range result.Diagnostics {
				got = got || diagnostic.Code == "ERA178" && diagnostic.Line == 7 && strings.Contains(diagnostic.Message, "DT_COLUMN_ADD")
			}
			if got != test.want {
				t.Fatalf("ERA178 = %v, want %v: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestDataTableColumnNamesNativeNames(t *testing.T) {
	for _, name := range []string{"이름", "名", "label space", "first-name", "first.name", "123"} {
		for _, level := range []string{"light", "full"} {
			t.Run(name+level, func(t *testing.T) {
				for _, invalid := range []bool{false, true} {
					dir := t.TempDir()
					columnType := "1"
					if invalid {
						columnType = `"long"`
					}
					source := "\ufeff@MAIN\n#DIMS USER_OUT,1\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"" + name + "\"," + columnType + "\nDT_COLUMN_NAMES \"d\",USER_OUT\nRETURN\n"
					mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", AnalysisLevel: level})
					if err != nil {
						t.Fatal(err)
					}
					if got := hasDiagnostic(result, "ERA178", 5); got != invalid {
						t.Fatalf("type ERA178 = %v, want %v: %+v", got, invalid, result.Diagnostics)
					}
					if got := hasDiagnostic(result, "ERA178", 6); got == invalid {
						t.Fatalf("capacity ERA178 = %v, want %v: %+v", got, !invalid, result.Diagnostics)
					}
				}
			})
		}
	}
}

func TestDataTableColumnTypeReferenceTail(t *testing.T) {
	for _, tail := range []struct {
		expression string
		want       bool
	}{
		{"USER_REF:0", true},
		{"USER_REF:999", true},
		{"USER_REF:(1/0)", false},
	} {
		t.Run(tail.expression, func(t *testing.T) {
			source := "@MAIN\n#DIM USER_A,2\nCALL USER_F(USER_A)\nRETURN\n@USER_F(USER_REF)\n#DIM REF USER_REF,0\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"name\",0," + tail.expression + "\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
			got := false
			for _, diagnostic := range result.Diagnostics {
				got = got || diagnostic.Code == "ERA178" && diagnostic.Line == 9 && strings.Contains(diagnostic.Message, "DT_COLUMN_ADD")
			}
			if got != tail.want {
				t.Fatalf("type ERA178 = %v, want %v: %+v", got, tail.want, result.Diagnostics)
			}
		})
	}
}

func TestDataTableSchemaNonliteralOperands(t *testing.T) {
	for _, test := range []struct {
		name, setup string
	}{
		{"constant type", `DT_COLUMN_ADD "d","A",USER_ONE`},
		{"constant nullable", `DT_COLUMN_ADD "d","A",1,USER_ONE`},
		{"mutable nullable", `DT_COLUMN_ADD "d","A",1,USER_N`},
		{"call nullable", `DT_COLUMN_ADD "d","A",1,ABS(1)`},
		{"dynamic clear", "DT_COLUMN_ADD \"d\",\"A\",1\nDT_CLEAR USER_KEY"},
		{"dynamic case", "DT_COLUMN_ADD \"d\",\"A\",1\nDT_NOCASE \"d\",USER_N"},
		{"dynamic query", "DT_COLUMN_ADD \"d\",\"A\",1\nDT_COLUMN_EXIST \"d\",USER_NAME"},
	} {
		for _, level := range []string{"light", "full"} {
			t.Run(test.name+level, func(t *testing.T) {
				source := "@MAIN\n#DIM CONST USER_ONE=1\n#DIM USER_N\n#DIMS USER_KEY\n#DIMS USER_NAME\n#DIMS USER_OUT,1\nUSER_N=1\nUSER_KEY '= \"d\"\nUSER_NAME '= \"A\"\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\n" + test.setup + "\nDT_COLUMN_NAMES \"d\",USER_OUT\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: testEngineEM, AnalysisLevel: level})
				line := 12 + strings.Count(test.setup, "\n") + 1
				if !hasDiagnostic(result, "ERA178", line) {
					t.Fatalf("missing capacity ERA178: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestDataTableColumnNamesDefaultSystemSize(t *testing.T) {
	for _, count := range []int{99, 100} {
		for _, output := range []string{"", ",RESULTS"} {
			for _, level := range []string{"light", "full"} {
				t.Run(strconv.Itoa(count)+output+level, func(t *testing.T) {
					var source strings.Builder
					source.WriteString("@MAIN\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\n")
					for i := range count {
						source.WriteString("DT_COLUMN_ADD \"d\",\"LABEL" + strconv.Itoa(i) + "\",1\n")
					}
					source.WriteString("DT_COLUMN_NAMES \"d\"" + output + "\nRETURN\n")
					result := analyzeSource(t, source.String(), model.Config{Engine: testEngineEM, AnalysisLevel: level})
					if got, want := hasDiagnostic(result, "ERA178", count+4), count == 100; got != want {
						t.Fatalf("capacity ERA178 = %v, want %v: %+v", got, want, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestDataTableColumnNameEquivalence(t *testing.T) {
	for _, test := range []struct {
		first, second string
		size          int
		want          bool
	}{
		{"이름", "other", 2, true},
		{"label space", "other", 2, true},
		{"label space", "labelspace", 2, false},
		{"이름", "이름", 2, false},
		{"A_B", "AB", 2, true},
		{"i-d", "id", 1, true},
	} {
		t.Run(test.first+test.second, func(t *testing.T) {
			source := "\ufeff@MAIN\n#DIMS USER_OUT," + strconv.Itoa(test.size) + "\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\nDT_COLUMN_ADD \"d\",\"" + test.first + "\",1\nDT_COLUMN_ADD \"d\",\"" + test.second + "\",1\nDT_COLUMN_NAMES \"d\",USER_OUT\nRETURN\n"
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA178", 7); got != test.want {
				t.Fatalf("capacity ERA178 = %v, want %v: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}
