package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestPrintValueParseFrontier(t *testing.T) {
	for _, engine := range []string{"emuera-em", "emuera-1824", "common"} {
		for _, load := range []string{"NO", "YES"} {
			for _, tc := range []struct {
				name, expression, want string
				avoid                  []string
			}{
				{"invalid method type", `SQRT(-1),ABS("x")`, "ABS", []string{"SQRT"}},
				{"invalid method type after zero", `1/0,ABS("x")`, "ABS", []string{"ERA146"}},
				{"type before shape", `ABS("x"),GETNUM(USER_A,"x",0,0)`, "ABS", []string{"GETNUM"}},
				{"shape before type", `GETNUM(USER_A,"x",0,0),ABS("x")`, "GETNUM", []string{"ABS"}},
				{"type before type", `ABS("x"),STRLENS(1)`, "ABS", []string{"STRLENS"}},
				{"operator before type", `1+"a",ABS("x")`, "invalid operator", []string{"ABS"}},
				{"type before operator", `ABS("x"),1+"a"`, "ABS", []string{"invalid operator"}},
				{"index before type", `USER_A:0:0,ABS("x")`, "dimension", []string{"ABS"}},
				{"type before index", `ABS("x"),USER_A:0:0`, "ABS", []string{"dimension"}},
				{"undefined method", `SQRT(-1),USER_MISSING(1)`, "USER_MISSING", []string{"SQRT"}},
				{"invalid index rank", `SQRT(-1),USER_A:0:0`, "dimension", []string{"SQRT"}},
				{"invalid index after bounds", `USER_A:9,USER_A:0:0`, "dimension", []string{"outside declared"}},
				{"invalid index alone", `USER_A:0:0`, "dimension", nil},
				{"invalid mixed add", `SQRT(-1),1+"a"`, "invalid operator", []string{"SQRT"}},
				{"invalid mixed equality", `1=="a"`, "invalid operator", nil},
				{"invalid unary", `-"a"`, "invalid operator", nil},
				{"valid mixed multiplication", `1*"a"`, "", []string{"invalid operator"}},
				{"valid string comparison", `"a"<"b"`, "", []string{"invalid operator"}},
				{"unknown operand", `USER_UNDECLARED+"a"`, "", []string{"invalid operator"}},
			} {
				t.Run(engine+"/"+load+"/"+tc.name, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+load+"\nReduce arguments on load:"+load+"\n"), 0o600)
					source := "@MAIN\n#DIM USER_A,3\nPRINTV " + tc.expression + "\nRETURN\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
					if err != nil {
						t.Fatal(err)
					}
					found := tc.want == ""
					for _, diagnostic := range result.Diagnostics {
						found = found || strings.Contains(diagnostic.Message, tc.want)
						for _, forbidden := range tc.avoid {
							if diagnostic.Code == forbidden || strings.Contains(diagnostic.Message, forbidden) {
								t.Fatalf("unreached diagnostic: %+v", result.Diagnostics)
							}
						}
					}
					if !found {
						t.Fatalf("missing %q: %+v", tc.want, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestPrintValueLegacyParseBeforeInvalidShape(t *testing.T) {
	for _, load := range []string{"NO", "YES"} {
		for _, tc := range []struct {
			engine, want, avoid string
		}{
			{"emuera-em", "GETNUM", "GETBIT"},
			{"emuera-1824", "GETBIT", "GETNUM"},
			{"common", "", "GETBIT"},
		} {
			t.Run(tc.engine+"/"+load, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+load+"\nReduce arguments on load:"+load+"\n"), 0o600)
				source := "@MAIN\n#DIM USER_A,3\nPRINTV GETBIT(1,64),GETNUM(USER_A,\"x\",0,0)\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: tc.engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if tc.want == "" && len(result.Diagnostics) != 0 {
					t.Fatalf("engine-specific parse failure: %+v", result.Diagnostics)
				}
				found := tc.want == ""
				for _, d := range result.Diagnostics {
					found = found || strings.Contains(d.Message, tc.want)
					if strings.Contains(d.Message, tc.avoid) {
						t.Fatalf("later parse failure: %+v", result.Diagnostics)
					}
				}
				if !found {
					t.Fatalf("missing %s: %+v", tc.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestOperatorTypeErrorsInExpressions(t *testing.T) {
	for _, statement := range []string{
		`USER_X=1+"a"`,
		`IF 1=="a"` + "\nENDIF",
		`SIF -"a"` + "\nPRINTV 1",
		`PRINTS "a"-"b"`,
	} {
		t.Run(statement, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_X\n" + statement + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA159" && strings.Contains(diagnostic.Message, "invalid operator") {
					return
				}
			}
			t.Fatalf("missing operator type error: %+v", result.Diagnostics)
		})
	}
}

func TestPrintValueLegacyParseBeforeInvalidType(t *testing.T) {
	for _, load := range []string{"NO", "YES"} {
		for _, test := range []struct {
			engine, expression, want string
		}{
			{"emuera-em", `GETBIT(1,64),ABS("x")`, "ABS"},
			{"emuera-1824", `GETBIT(1,64),ABS("x")`, "GETBIT"},
			{"common", `GETBIT(1,64),ABS("x")`, ""},
			{"emuera-em", `ABS("x"),GETBIT(1,64)`, "ABS"},
			{"emuera-1824", `ABS("x"),GETBIT(1,64)`, "ABS"},
			{"common", `ABS("x"),GETBIT(1,64)`, "ABS"},
			{"emuera-em", `GETBIT(1,64),1+"a"`, "invalid operator"},
			{"emuera-1824", `GETBIT(1,64),1+"a"`, "GETBIT"},
			{"common", `GETBIT(1,64),1+"a"`, ""},
			{"emuera-em", `1+"a",GETBIT(1,64)`, "invalid operator"},
			{"emuera-1824", `1+"a",GETBIT(1,64)`, "invalid operator"},
			{"common", `1+"a",GETBIT(1,64)`, "invalid operator"},
		} {
			t.Run(test.engine+"/"+load+"/"+test.expression, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+load+"\nReduce arguments on load:"+load+"\n"), 0o600)
				source := "@MAIN\nPRINTV " + test.expression + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if test.want == "" {
					if len(result.Diagnostics) != 0 {
						t.Fatalf("engine-specific parse failure: %+v", result.Diagnostics)
					}
					return
				}
				if len(result.Diagnostics) != 1 || !strings.Contains(result.Diagnostics[0].Message, test.want) {
					t.Fatalf("want %s only: %+v", test.want, result.Diagnostics)
				}
			})
		}
	}
}

func TestNestedLegacyParseBeforeInvalidParentShape(t *testing.T) {
	for _, load := range []string{"NO", "YES"} {
		for _, test := range []struct {
			engine, want string
		}{
			{"emuera-em", "GETNUM"},
			{"emuera-1824", "GETBIT"},
			{"common", ""},
		} {
			t.Run(test.engine+"/"+load, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:"+load+"\nReduce arguments on load:"+load+"\n"), 0o600)
				source := "@MAIN\n#DIM USER_A,3\nPRINTV GETNUM(USER_A,TOSTR(GETBIT(1,64)),0,0)\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if test.want == "" {
					if len(result.Diagnostics) != 0 {
						t.Fatalf("engine-specific first parse failure: %+v", result.Diagnostics)
					}
					return
				}
				if len(result.Diagnostics) != 1 || !strings.Contains(result.Diagnostics[0].Message, test.want) {
					t.Fatalf("want %s only: %+v", test.want, result.Diagnostics)
				}
			})
		}
	}
}
