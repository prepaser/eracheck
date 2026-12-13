package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestMutatingDivisor(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			expr, initial, command string
			fault                  bool
		}{
			{"USER_Z/--USER_Z", "1", "PRINTV ", true},
			{"USER_Z/--USER_Z", "0", "PRINTV ", false},
			{"USER_Z/++USER_Z", "0", "PRINTV ", false},
			{"USER_Z/USER_Z++", "0", "PRINTV ", true},
			{"USER_Z/(--USER_Z+0)", "1", "PRINTV ", true},
			{"USER_Z/(USER_Z++ + 0)", "0", "PRINTV ", true},
			{"USER_Z/--USER_Z", "1", "PRINTFORM ", true},
			{"USER_Z/--USER_Z", "0", "PRINTFORM ", false},
			{"USER_Z/USER_Z++", "0", "PRINTFORM ", true},
		} {
			t.Run(engine+tc.command+tc.expr+tc.initial, func(t *testing.T) {
				dir := t.TempDir()
				mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
				operand := tc.expr
				if tc.command == "PRINTFORM " {
					operand = "{" + operand + "}{++USER_X}"
				}
				source := "@MAIN\n#DIM USER_Z\n#DIM USER_X\n#DIM USER_D\nUSER_Z=" + tc.initial + "\nUSER_X=0\nUSER_D=0\nSKIPDISP 0\n" + tc.command + operand + "\nIF USER_X==1\nPRINTV 1/USER_D\nENDIF\nRETURN\n"
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, AnalysisLevel: "full"})
				if err != nil || hasDiagnostic(result, "ERA146", 9) != tc.fault {
					t.Fatalf("fault want %v: %v, %+v", tc.fault, err, result.Diagnostics)
				}
				if tc.command == "PRINTFORM " && hasDiagnostic(result, "ERA146", 11) == tc.fault {
					t.Fatalf("continuation after fault %v: %+v", tc.fault, result.Diagnostics)
				}
			})
		}
	}
}

func TestFormattedWidthFailureStopsFollowingDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		command, width string
		fault          bool
	}{
		{`PRINTS @"{1,USER_W}"`, "-1", true},
		{`PRINTS @"{1,USER_W}"`, "1", false},
		{`PRINTV STRLENS(@"{1,USER_W}")`, "-1", true},
		{`PRINTV STRLENS(@"{1,USER_W}")`, "1", false},
		{`USER_S = {1,USER_W}`, "-1", true},
		{`USER_S = {1,USER_W}`, "1", false},
		{`USER_S '= @"{1,USER_W}"`, "-1", true},
		{`USER_S '= @"{1,USER_W}"`, "1", false},
	} {
		t.Run(tc.command+tc.width, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
			source := "@MAIN\n#DIM USER_W\n#DIM USER_Z\n#DIMS USER_S\nUSER_W=" + tc.width + "\nUSER_Z=0\nSKIPDISP 0\n" + tc.command + "\nPRINTV 1/USER_Z\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if err != nil || hasDiagnostic(result, "ERA146", 9) == tc.fault {
				t.Fatalf("failure %v: %v, %+v", tc.fault, err, result.Diagnostics)
			}
		})
	}
}
