package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFormattedFirstFailure(t *testing.T) {
	cases := []struct {
		name, command, want, blocked string
	}{
		{"width before division", `PRINTFORM {1,USER_W}{1/USER_Z}`, "ERA156", "ERA146"},
		{"division before width", `PRINTFORM {1/USER_Z}{1,USER_W}`, "ERA146", "ERA156"},
		{"builtin before division", `PRINTFORM {GETBIT(USER_N,64)}{1/USER_Z}`, "ERA178", "ERA146"},
		{"division before builtin", `PRINTFORM {1/USER_Z}{GETBIT(USER_N,64)}`, "ERA146", "ERA178"},
		{"duplicate builtin", `PRINTFORM {GETBIT(USER_N,64)}{GETBIT(USER_N,64)}{GETBIT(USER_N,64)}`, "ERA178", "ERA146"},
		{"skipped nested builtin", `PRINTFORM {0 && GETBIT(USER_N,64)}{1/USER_Z}`, "ERA146", "ERA178"},
		{"skipped and reached builtin", `PRINTFORM {0 && GETBIT(USER_N,64)}{GETBIT(USER_N,64)}`, "ERA178", "ERA146"},
		{"inactive division", `PRINTFORM \@1?{1,USER_W}#{1/USER_Z}\@`, "ERA156", "ERA146"},
		{"inactive literal construction", `PRINTFORM \@1?{1,USER_W}#{1/0}\@`, "ERA146", "ERA156"},
		{"invalid later call construction", `PRINTFORM {1,USER_W}{STRLENS()}`, "ERA178", "ERA156"},
		{"invalid later argument type", `PRINTFORM {1,USER_W}{STRLENS(1)}`, "ERA178", "ERA156"},
		{"unselected width", `PRINTFORM \@0?{1,USER_W}#ok\@`, "", "ERA156"},
		{"selected width mutation", `PRINTFORM \@1?{1,--USER_I}#ok\@`, "ERA156", "ERA146"},
		{"later width mutation", `PRINTFORM {1}{1,--USER_I}`, "ERA156", "ERA146"},
		{"formatted print", `PRINTS @"{1/USER_Z}"`, "ERA146", "ERA156"},
		{"formatted call", `PRINTV STRLENS(@"{1/USER_Z}")`, "ERA146", "ERA156"},
		{"formatted assignment", `USER_S '= @"{1/USER_Z}"`, "ERA146", "ERA156"},
		{"raw assignment branch", `USER_S = \@USER_N?{1/USER_Z}#ok\@`, "ERA146", "ERA156"},
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range cases {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				want, blocked := tc.want, tc.blocked
				legacyGetBit := engine == "emuera-1824" && (tc.name == "builtin before division" || tc.name == "division before builtin" || tc.name == "duplicate builtin" || tc.name == "skipped nested builtin" || tc.name == "skipped and reached builtin")
				if legacyGetBit {
					want, blocked = "ERA178", "ERA146"
				}
				dir := t.TempDir()
				mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), 0o600)
				source := "@MAIN\n#DIM USER_W\n#DIM USER_Z\n#DIM USER_N\n#DIM USER_I\n#DIMS USER_S\nUSER_W=-1\nUSER_Z=0\nUSER_N=1\nUSER_I=0\nSKIPDISP 0\n" + tc.command + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil || want != "" && !hasDiagnostic(result, want, 12) || hasDiagnostic(result, blocked, 12) {
					t.Fatalf("want %s before %s: %v, %+v", want, blocked, err, result.Diagnostics)
				}
				if !legacyGetBit && (tc.name == "duplicate builtin" || tc.name == "skipped and reached builtin") {
					count := 0
					for _, diagnostic := range result.Diagnostics {
						if diagnostic.Line == 12 && diagnostic.Code == "ERA178" {
							count++
						}
					}
					if count != 1 {
						t.Fatalf("got %d errors, want first error only: %+v", count, result.Diagnostics)
					}
				}
			})
		}
	}
}

func TestFormattedAssignmentCallEffects(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, command, condition string
		}{
			{"raw call", `USER_S = {USER_F()}`, `USER_G==1`},
			{"skipped raw call", `USER_S = \@0?{USER_F()}#ok\@`, `USER_G==0`},
			{"inactive builtin", `USER_S '= @"\@0?{CHKDATA(0)}#ok\@"`, `RESULT==0`},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), 0o600)
				mustWriteFile(t, filepath.Join(dir, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
				source := "@MAIN\n#DIM USER_Z\n#DIMS USER_S\nUSER_G=0\nUSER_Z=0\nRESULT=0\nSKIPDISP 0\n" + tc.command + "\nIF " + tc.condition + "\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F()\n#FUNCTION\nUSER_G=1\nRETURNF 1\n"
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil || !hasDiagnostic(result, "ERA146", 10) {
					t.Fatalf("expected reached division: %v, %+v", err, result.Diagnostics)
				}
			})
		}
	}
}
