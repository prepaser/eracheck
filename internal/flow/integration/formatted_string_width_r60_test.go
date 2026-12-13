package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFormattedStringWidthCompletion(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, mode := range []string{"raw", "quoted", "wrapped"} {
			for _, width := range []struct {
				expr string
				add  int
			}{
				{"USER_W", 0},
				{"USER_W++", 0},
				{"++USER_W", 1},
			} {
				for _, initial := range []int{-2, -1, 0} {
					for _, numeric := range []bool{false, true} {
						t.Run(fmt.Sprintf("%s/%s/%s/%d/%t", engine, mode, width.expr, initial, numeric), func(t *testing.T) {
							root := t.TempDir()
							field := "%USER_S," + width.expr + "%"
							want := "ERA146"
							if numeric {
								field = "{1," + width.expr + "}"
								if initial+width.add < 0 {
									want = "ERA156"
								}
							}
							body := field + "{1/USER_Z}"
							command := "PRINTFORM " + body
							switch mode {
							case "quoted":
								command = `PRINTS @"` + body + `"`
							case "wrapped":
								command = `PRINTV STRLENS(@"` + body + `")`
							}
							source := fmt.Sprintf("@MAIN\n#DIMS USER_S\n#DIM USER_W\n#DIM USER_Z\nUSER_S '= \"x\"\nUSER_W=%d\nUSER_Z=0\nSKIPDISP 0\n%s\nRETURN\n", initial, command)
							mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
							result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
							if err != nil || !hasDiagnostic(result, want, 9) {
								t.Fatalf("missing %s: %v, %+v", want, err, result.Diagnostics)
							}
							other := "ERA146"
							if want == other {
								other = "ERA156"
							}
							if hasDiagnostic(result, other, 9) {
								t.Fatalf("unexpected %s: %+v", other, result.Diagnostics)
							}
						})
					}
				}
			}
		}
	}
}

func TestFormattedStringWidthOverflow(t *testing.T) {
	for _, tc := range []struct {
		width string
		want  bool
	}{
		{"-2", true},
		{"-2147483648", false},
	} {
		t.Run(tc.width, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIMS USER_S\n#DIM USER_W\n#DIM USER_Z\nUSER_S '= \"あ\"\nUSER_W=" + tc.width + "\nUSER_Z=0\nSKIPDISP 0\nPRINTS @\"%USER_S,USER_W%{1/USER_Z}\"\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil || hasDiagnostic(result, "ERA146", 9) != tc.want {
				t.Fatalf("division diagnostic = %v, want %v: %+v", err, tc.want, result.Diagnostics)
			}
		})
	}
}

func TestFormattedWidthRangeCompletion(t *testing.T) {
	for _, tc := range []struct {
		name, width string
		numeric     bool
		want        bool
	}{
		{"numeric mixed", "RAND:2-1", true, false},
		{"numeric nonnegative", "RAND:2", true, true},
		{"numeric crosses int32 sign", "2147483647+RAND:2", true, false},
		{"numeric wraps to nonnegative", "4294967296", true, true},
		{"string mixed", "RAND:2-1", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			field := "%USER_S,USER_W%"
			if tc.numeric {
				field = "{1,USER_W}"
			}
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				for _, mode := range []string{"quoted", "raw"} {
					root := t.TempDir()
					command := "PRINTS @\"" + field + "{1/USER_Z}\""
					if mode == "raw" {
						command = "PRINTFORM " + field + "{1/USER_Z}"
					}
					source := "@MAIN\n#DIMS USER_S\n#DIM USER_W\n#DIM USER_Z\nUSER_S '= \"x\"\nUSER_W=" + tc.width + "\nUSER_Z=0\nSKIPDISP 0\n" + command + "\nRETURN\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
					if err != nil || hasDiagnostic(result, "ERA146", 9) != tc.want {
						t.Fatalf("%s/%s division diagnostic = %v, want %v: %+v", engine, mode, err, tc.want, result.Diagnostics)
					}
				}
			}
		})
	}
}
