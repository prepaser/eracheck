package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"testing"
)

func TestEmueraEMMapLifecycleResultsFeedExistingDiagnostics(t *testing.T) {
	dir := t.TempDir()
	source := `@MAIN
MAP_RELEASE "missing"
IF MAP_SET("missing", "key", "value") != -1
  PRINTL unreachable
ENDIF
MAP_CREATE "present"
IF MAP_CLEAR("present") != 1
  PRINTL unreachable
ENDIF
MAP_CREATE "present"
IF MAP_HAS("present", "key") < 0
  PRINTL unreachable
ENDIF
`
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)

	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []int{3, 7, 11} {
		if !hasDiagnostic(result, "ERA200", line) {
			t.Fatalf("missing ERA200 at line %d: %#v", line, result.Diagnostics)
		}
	}
}

func TestMapLifecycleResultRefinementRequiresProfileAndLiterals(t *testing.T) {
	dir := t.TempDir()
	source := `@MAIN
#DIMS KEY
MAP_RELEASE "missing"
IF MAP_SET("missing", "key", "value") != -1
  PRINTL profile-specific
ENDIF
IF MAP_SET("missing", KEY, "value") != -1
  PRINTL dynamic
ENDIF
`
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)

	common, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(common, "ERA200", 4) || hasDiagnostic(common, "ERA200", 7) {
		t.Fatalf("common profile refined MAP results: %#v", common.Diagnostics)
	}
	emuera, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(emuera, "ERA200", 4) || hasDiagnostic(emuera, "ERA200", 7) {
		t.Fatalf("literal boundary diagnostics: %#v", emuera.Diagnostics)
	}
}
