package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRawFormattedCallPostForEventOccurrences(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, owner, following string
		}{
			{"function", "MAIN", ""},
			{"repeated event", "EVENTCOMEND", "@EVENTCOMEND\nRETURN\n"},
			{"repeated event with same local", "EVENTCOMEND", "@EVENTCOMEND\n#DIMS USER_S\nRETURN\n"},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				dir := t.TempDir()
				mustWriteFile(t, filepath.Join(dir, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
				mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\nReduce arguments on load:NO\n"), 0o600)
				source := "@" + test.owner + "\n#DIM USER_Z\n#DIMS USER_S\nUSER_Z=0\nUSER_G=0\nUSER_S = {USER_F()}\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n" + test.following + "@USER_F()\n#FUNCTION\nUSER_G=1\nRETURNF 1\n"
				mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil || !hasDiagnostic(result, "ERA200", 7) || !hasDiagnostic(result, "ERA146", 8) {
					t.Fatalf("raw call post was not certified: %v, %+v", err, result.Diagnostics)
				}
			})
		}
	}
}

func TestUnreachableRawFormattedCallDoesNotChangeCallerSummary(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
	mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("ReduceArgumentOnLoad:NO\n"), 0o600)
	source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nUSER_G=0\nCALL USER_H\nIF USER_G==0\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_H\n#DIMS USER_S\nIF 0\nUSER_S = {USER_F()}\nENDIF\nRETURN\n@USER_F()\n#FUNCTION\nUSER_G=1\nRETURNF 1\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil || !hasDiagnostic(result, "ERA200", 6) || !hasDiagnostic(result, "ERA146", 7) {
		t.Fatalf("unreachable raw call changed caller facts: %v, %+v", err, result.Diagnostics)
	}
}
