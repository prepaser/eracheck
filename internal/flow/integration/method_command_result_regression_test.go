package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestMethodCommandResultSlots(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, source, code string
			want               bool
		}{
			{"numeric safe", "RESULT=0\nABS 1\nPRINTV 1/RESULT\n", "ERA146", false},
			{"numeric fault", "RESULT=1\nABS 0\nPRINTV 1/RESULT\n", "ERA146", true},
			{"string result", "RESULTS '= \"OLD\"\nTOSTR 1\nIF RESULTS==\"OLD\"\nPRINTL stale\nENDIF\n", "ERA200", false},
			{"expression result unchanged", "#DIM USER_N\nRESULT=0\nUSER_N=ABS(1)\nPRINTV 1/RESULT\n", "ERA146", true},
			{"explicit command wins", "#DIM USER_N\nRESULT=0\nPOWER USER_N,2,2\nPRINTV 1/RESULT\n", "ERA146", true},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, "main.erb"), []byte("@MAIN\n"+tc.source+"RETURN\n"), 0600); err != nil {
					t.Fatal(err)
				}
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine})
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, diagnostic := range result.Diagnostics {
					found = found || diagnostic.Code == tc.code
				}
				if found != tc.want {
					t.Fatalf("%s=%v, diagnostics=%+v", tc.code, found, result.Diagnostics)
				}
			})
		}
	}
}

func TestMethodCommandProfileFallback(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			dir := t.TempDir()
			source := "@MAIN\nRESULT=0\nOUTPUTLOG\nPRINTV 1/RESULT\nRETURN\n"
			if err := os.WriteFile(filepath.Join(dir, "main.erb"), []byte(source), 0600); err != nil {
				t.Fatal(err)
			}
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine})
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range result.Diagnostics {
				if d.Code == "ERA213" || engine != "emuera-1824" && d.Code == "ERA146" {
					t.Fatalf("invalid profile fallback diagnostic: %+v", result.Diagnostics)
				}
			}
		})
	}
}
