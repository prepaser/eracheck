package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestOrdinaryTerminalSummary(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, call, prefix, divisor string
			terminal                    bool
		}{
			{"terminal", "CALL USER_F", "", "0", true},
			{"terminal after display", "CALL USER_F", "SKIPDISP 0\n", "0", true},
			{"returns", "CALL USER_F", "", "1", false},
			{"conditional call skipped", "SIF 0\nCALL USER_F", "", "0", false},
			{"optional missing", "TRYCALL USER_MISSING", "", "0", false},
			{"unsupported prefix", "CALL USER_F", "IF RAND:2\nRETURN\nENDIF\n", "0", false},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_Z\nSKIPDISP 0\n" + tc.call + "\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F\n#DIM USER_N\n#DIM USER_R\n" + tc.prefix + "USER_N=" + tc.divisor + "\nUSER_R=1/USER_N\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				line := 6
				if tc.name == "conditional call skipped" {
					line++
				}
				if err != nil || hasDiagnostic(result, "ERA146", line) == tc.terminal {
					t.Fatalf("terminal=%v: %v, %+v", tc.terminal, err, result.Diagnostics)
				}
				if tc.terminal && !hasDiagnostic(result, "ERA146", 12+strings.Count(tc.prefix, "\n")) {
					t.Fatalf("missing callee failure: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestOrdinaryTerminalSummaryUsesCallerGlobal(t *testing.T) {
	for _, tc := range []struct {
		name, value, prefix string
		terminal            bool
	}{
		{"zero", "0", "", true},
		{"nonzero", "1", "", false},
		{"unknown", "RAND:2", "", false},
		{"callee overwrites", "0", "USER_G=1\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
			source := "@MAIN\n#DIM USER_Z\nSKIPDISP 0\nUSER_G=" + tc.value + "\nCALL USER_F\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n@USER_F\n#DIM USER_R\n" + tc.prefix + "USER_R=1/USER_G\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || hasDiagnostic(result, "ERA146", 7) == tc.terminal {
				t.Fatalf("terminal=%v: %v, %+v", tc.terminal, err, result.Diagnostics)
			}
		})
	}
}
