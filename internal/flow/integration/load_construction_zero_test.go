package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestLoadConstructionZeroUsesInitialValue(t *testing.T) {
	for _, tc := range []struct {
		name, reduction, mode string
		wantLine              int
	}{
		{"load fails", "YES", "1/(++USER_X-1)", 8},
		{"load succeeds", "YES", "1/(++USER_X)", 11},
		{"runtime mode", "NO", "1/(++USER_X-1)", 14},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("Reduce argument on load:"+tc.reduction+"\n"), 0o600)
			source := fmt.Sprintf("@MAIN\n#DIM USER_A,3\n#DIM USER_X\n#DIM USER_Z\nUSER_X=1\nUSER_Z=0\nSKIPDISP 0\nPRINTV GETNUM(USER_A,\"key\",%s)\nIF USER_X==1\nSKIPDISP 0\nPRINTV 1/USER_Z\nENDIF\nIF USER_X==2\nPRINTV 1/USER_Z\nENDIF\nRETURN\n", tc.mode)
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			var lines []int
			for _, d := range result.Diagnostics {
				if d.Code == "ERA146" {
					lines = append(lines, d.Line)
				}
			}
			if len(lines) != 1 || lines[0] != tc.wantLine {
				t.Fatalf("division lines = %v, want [%d]; diagnostics: %+v", lines, tc.wantLine, result.Diagnostics)
			}
		})
	}
	for _, profile := range []string{"common", "emuera-1824"} {
		t.Run(profile, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("Reduce argument on load:YES\n"), 0o600)
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte("@MAIN\n#DIM USER_A,3\n#DIM USER_X\nUSER_X=1\nPRINTV GETNUM(USER_A,\"key\",1/(++USER_X-1))\nRETURN\n"), 0o600)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: profile, World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" && diagnostic.Line == 5 {
					t.Fatalf("unexpected load-time error: %+v", diagnostic)
				}
			}
		})
	}
}
