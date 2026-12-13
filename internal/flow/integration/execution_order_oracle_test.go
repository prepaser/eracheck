package integration

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

type oracleLine struct {
	site string
	text string
}

type oracleDiagnostic struct {
	site string
	code string
}

func executionOracleSource(lines []oracleLine, spaced bool) (string, map[int]string) {
	var source strings.Builder
	sites := make(map[int]string)
	lineNumber := 1
	for _, line := range lines {
		if spaced && line.site != "" {
			source.WriteString("; preceding comment\n\n")
			lineNumber += 2
		}
		if line.site != "" {
			sites[lineNumber] = line.site
		}
		if spaced && !strings.HasPrefix(line.text, "@") && !strings.HasPrefix(line.text, "#") {
			source.WriteString("  ")
		}
		source.WriteString(line.text)
		source.WriteByte('\n')
		lineNumber++
	}
	return source.String(), sites
}

func executionOracleCheck(t *testing.T, lines []oracleLine, engine string, debug, spaced bool, want []oracleDiagnostic) {
	t.Helper()
	executionOracleCheckMode(t, lines, engine, debug, spaced, "NO", want)
}

func executionOracleCheckMode(t *testing.T, lines []oracleLine, engine string, debug, spaced bool, reduction string, want []oracleDiagnostic) {
	t.Helper()
	source, sites := executionOracleSource(lines, spaced)
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	config := "Reduce argument on load:" + reduction + "\nReduceArgumentOnLoad:" + reduction + "\n"
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte(config), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Debug: debug})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result, "ERA138", "ERA146", "ERA156", "ERA178")
	var got []oracleDiagnostic
	for _, diagnostic := range result.Diagnostics {
		switch diagnostic.Code {
		case "ERA138", "ERA146", "ERA156", "ERA178":
			got = append(got, oracleDiagnostic{sites[diagnostic.Line], diagnostic.Code})
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("diagnostics = %v, want %v\nsource:\n%s\nall diagnostics: %+v", got, want, source, result.Diagnostics)
	}
}

func TestExecutionOrderOracle(t *testing.T) {
	operations := []struct {
		name  string
		lines []string
		debug bool
	}{
		{"print", []string{"PRINTV (--USER_N)+1/USER_N"}, false},
		{"assignment", []string{"USER_R=(--USER_N)+1/USER_N"}, false},
		{"if", []string{"IF (--USER_N)+1/USER_N", "PRINTL body", "ENDIF"}, false},
		{"while", []string{"WHILE (--USER_N)+1/USER_N", "BREAK", "WEND"}, false},
		{"power", []string{"POWER USER_R,(--USER_N)+1/USER_N,2"}, false},
		{"assert", []string{"ASSERT (--USER_N)+1/USER_N"}, true},
	}
	for _, operation := range operations {
		for _, initial := range []int{1, 2} {
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				for _, spaced := range []bool{false, true} {
					name := fmt.Sprintf("%s/n=%d/%s/spaced=%t", operation.name, initial, engine, spaced)
					t.Run(name, func(t *testing.T) {
						lines := []oracleLine{{"", "@MAIN"}, {"", "#DIM USER_N"}, {"", "#DIM USER_R"}, {"", "#DIM USER_Z"}, {"", "SKIPDISP 0"}, {"", fmt.Sprintf("USER_N=%d", initial)}}
						for i, line := range operation.lines {
							site := ""
							if i == 0 {
								site = "operation"
							}
							lines = append(lines, oracleLine{site, line})
						}
						lines = append(lines, oracleLine{"", "USER_Z=0"}, oracleLine{"sentinel", "PRINTV 1/USER_Z"}, oracleLine{"", "RETURN"})
						want := []oracleDiagnostic{{"operation", "ERA146"}}
						if initial == 2 {
							want = []oracleDiagnostic{{"sentinel", "ERA146"}}
						}
						executionOracleCheck(t, lines, engine, operation.debug, spaced, want)
					})
				}
			}
		}
	}
}

func TestExecutionOrderObservableWrites(t *testing.T) {
	operations := []struct{ name, statement string }{
		{"print", "PRINTV (--USER_N)+SQRT(USER_N)"},
		{"format", "PRINTFORM {(--USER_N)+SQRT(USER_N)}"},
		{"power", "POWER USER_R,2,--USER_N"},
		{"compound", "USER_R/=2+(--USER_N)"},
		{"batch", "USER_A:USER_I=(--USER_N)+1,2"},
	}
	for _, operation := range operations {
		for _, initial := range []int{1, 2} {
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				t.Run(fmt.Sprintf("%s/n=%d/%s", operation.name, initial, engine), func(t *testing.T) {
					lines := []oracleLine{
						{"", "@MAIN"}, {"", "#DIM USER_N"}, {"", "#DIM USER_R"}, {"", "#DIM USER_Z"}, {"", "#DIM USER_I"}, {"", "#DIM USER_A,4"},
						{"", "SKIPDISP 0"}, {"", "USER_R=5"}, {"", "USER_I=0"}, {"", fmt.Sprintf("USER_N=%d", initial)},
						{"operation", operation.statement}, {"observed write", "PRINTV 1/USER_N"}, {"", "USER_Z=0"}, {"sentinel", "PRINTV 1/USER_Z"}, {"", "RETURN"},
					}
					want := []oracleDiagnostic{{"observed write", "ERA146"}}
					if initial == 2 {
						want = []oracleDiagnostic{{"sentinel", "ERA146"}}
					}
					executionOracleCheck(t, lines, engine, false, false, want)
				})
			}
		}
	}
}

func TestExecutionOrderNonExecutionControls(t *testing.T) {
	cases := []struct {
		name      string
		setup     []string
		operation string
		after     []string
	}{
		{"skipped output", []string{"USER_N=1", "SKIPDISP 1"}, "PRINTV (--USER_N)+1/USER_N", []string{"SKIPDISP 0", "PRINTV 1/USER_N"}},
		{"short circuit", []string{"USER_N=1"}, "PRINTV 0 && ((--USER_N)+1/USER_N)", []string{"PRINTV 1/USER_N"}},
		{"unknown input", []string{"USER_N=RAND:2"}, "PRINTV 1/USER_N", nil},
	}
	for _, tc := range cases {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				lines := []oracleLine{{"", "@MAIN"}, {"", "#DIM USER_N"}, {"", "#DIM USER_Z"}, {"", "SKIPDISP 0"}}
				for _, line := range tc.setup {
					lines = append(lines, oracleLine{"", line})
				}
				lines = append(lines, oracleLine{"operation", tc.operation})
				for _, line := range tc.after {
					lines = append(lines, oracleLine{"", line})
				}
				lines = append(lines, oracleLine{"", "USER_Z=0"}, oracleLine{"sentinel", "PRINTV 1/USER_Z"}, oracleLine{"", "RETURN"})
				executionOracleCheck(t, lines, engine, false, true, []oracleDiagnostic{{"sentinel", "ERA146"}})
			})
		}
	}
}

func TestExecutionOrderBoundsAndDataTable(t *testing.T) {
	for _, invalid := range []bool{false, true} {
		for _, spaced := range []bool{false, true} {
			name := fmt.Sprintf("bounds/invalid=%t/spaced=%t", invalid, spaced)
			t.Run(name, func(t *testing.T) {
				index, want := 0, []oracleDiagnostic{{"sentinel", "ERA146"}}
				if invalid {
					index, want = 4, []oracleDiagnostic{{"operation", "ERA138"}}
				}
				lines := []oracleLine{
					{"", "@MAIN"}, {"", "#DIM USER_A,4"}, {"", "#DIM USER_I"}, {"", "#DIM USER_Z"}, {"", "SKIPDISP 0"},
					{"", fmt.Sprintf("USER_I=%d", index)}, {"operation", "PRINTV USER_A:USER_I"},
					{"", "USER_Z=0"}, {"sentinel", "PRINTV 1/USER_Z"}, {"", "RETURN"},
				}
				executionOracleCheck(t, lines, "emuera-em", false, spaced, want)
			})
		}
	}
	for _, initial := range []int{1, 2} {
		for _, spaced := range []bool{false, true} {
			t.Run(fmt.Sprintf("datatable/n=%d/spaced=%t", initial, spaced), func(t *testing.T) {
				lines := []oracleLine{
					{"", "@MAIN"}, {"", "#DIM USER_N"}, {"", "#DIM USER_Z"}, {"", "SKIPDISP 0"},
					{"", `DT_RELEASE "d"`}, {"", `DT_CREATE "d"`}, {"", fmt.Sprintf("USER_N=%d", initial)},
					{"operation", `DT_COLUMN_OPTIONS "d","id",DEFAULT,--USER_N,DEFAULT,1/USER_N`},
					{"", "USER_Z=0"}, {"sentinel", "PRINTV 1/USER_Z"}, {"", "RETURN"},
				}
				want := []oracleDiagnostic{{"operation", "ERA146"}}
				if initial == 2 {
					want = []oracleDiagnostic{{"sentinel", "ERA146"}}
				}
				executionOracleCheck(t, lines, "emuera-em", false, spaced, want)
			})
		}
	}
}

func TestExecutionOrderStringArrayReads(t *testing.T) {
	for _, operation := range []struct{ name, statement string }{
		{"direct", "PRINTS USER_S:USER_I"},
		{"method", "PRINTV STRLENS(USER_S:USER_I)"},
		{"formatted", "PRINTFORM %USER_S:USER_I%"},
	} {
		for _, index := range []int{0, 4} {
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				t.Run(fmt.Sprintf("%s/i=%d/%s", operation.name, index, engine), func(t *testing.T) {
					lines := []oracleLine{
						{"", "@MAIN"}, {"", "#DIMS USER_S,4"}, {"", "#DIM USER_I"}, {"", "#DIM USER_Z"}, {"", "SKIPDISP 0"},
						{"", fmt.Sprintf("USER_I=%d", index)}, {"operation", operation.statement},
						{"", "USER_Z=0"}, {"sentinel", "PRINTV 1/USER_Z"}, {"", "RETURN"},
					}
					want := []oracleDiagnostic{{"sentinel", "ERA146"}}
					if index == 4 {
						want = []oracleDiagnostic{{"operation", "ERA138"}}
					}
					executionOracleCheck(t, lines, engine, false, false, want)
				})
			}
		}
	}
}
