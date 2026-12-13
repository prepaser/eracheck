package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"testing"
)

func TestEmueraEMExistVarUsesCertifiedPositiveDeclarations(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "globals.erh"), []byte("#DIM VALUE\n#DIM CONST BIT = 1\n#DIMS MATRIX, 2, 3\n"), 0o600)
	source := `@MAIN
IF EXISTVAR("VALUE") != 1
  PRINTL unreachable
ENDIF
IF EXISTVAR("BIT") != 5
  PRINTL unreachable
ENDIF
IF EXISTVAR("MATRIX") != 10
  PRINTL unreachable
ENDIF
IF EXISTVAR("CHARANUM") != 5
  PRINTL unreachable
ENDIF
`
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)

	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []int{3, 6, 9, 12} {
		if !hasDiagnostic(result, "ERA200", line) {
			t.Fatalf("missing ERA200 at line %d: %#v", line, result.Diagnostics)
		}
	}
}

func TestExistVarRefinementRejectsUnknownAndOtherProfiles(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "globals.erh"), []byte("#DIM VALUE\n"), 0o600)
	source := `@MAIN
#DIMS NAME
IF EXISTVAR("VALUE") != 1
  PRINTL profile-specific
ENDIF
IF EXISTVAR("MISSING") != 0
  PRINTL absent
ENDIF
IF EXISTVAR(NAME) != 1
  PRINTL dynamic
ENDIF
`
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)

	common, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(common, "ERA200", 4) {
		t.Fatalf("common profile refined EXISTVAR: %#v", common.Diagnostics)
	}
	emuera, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(emuera, "ERA200", 4) || hasDiagnostic(emuera, "ERA200", 7) || hasDiagnostic(emuera, "ERA200", 10) {
		t.Fatalf("EXISTVAR precision boundary: %#v", emuera.Diagnostics)
	}
}

func TestExistVarDoesNotAssumeExactNameQuerySemantics(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Ignore case:NO\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, "globals.erh"), []byte("#DIM USER_V\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nIF EXISTVAR(\"user_v\") != 1\nPRINTL live\nENDIF\n"), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if hasDiagnostic(result, "ERA200", 2) || hasDiagnostic(result, "ERA200", 3) {
		t.Fatalf("uncertified exact-name query removed reachable code: %+v", result.Diagnostics)
	}
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Ignore case:YES\n"), 0o600)
	control, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, control)
	if !hasDiagnostic(control, "ERA200", 3) {
		t.Fatalf("case-folded positive control was not certified: %+v", control.Diagnostics)
	}
}
