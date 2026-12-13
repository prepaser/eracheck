package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"testing"
)

func TestDerivedConstInitializerRemainsWarning(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, testGlobalsFile), []byte("#DIM CONST USER_BASE = 0\n"), 0o644)
	s := "@MAIN\n\n#DIM CONST DERIVED = USER_BASE\nIF DERIVED\nPRINTL dead\nENDIF\nSIF DERIVED\nPRINTL skipped\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 2 || r.Infos != 0 || r.Diagnostics[0].Code != "ERA200" || r.Diagnostics[1].Code != "ERA153" {
		t.Fatalf("diagnostics = %+v", r.Diagnostics)
	}
}

func TestConstGateRejectsDeadNonconstantOperand(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM CONST OFF = 0\nIF OFF && MUTATE()\nPRINTL dead\nENDIF\n@MUTATE\n#FUNCTION\nRETURNF 1\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := AnalyzeWithOptions(d, model.Config{Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.Warnings != 1 || r.Infos != 0 || r.Diagnostics[0].Code != "ERA200" || r.Diagnostics[0].Proof == nil {
		t.Fatalf("diagnostics = %+v", r.Diagnostics)
	}
}

func TestDuplicateConstCannotProduceConfigGateInfo(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\n#DIM CONST OFF = 0\n#DIM CONST OFF = 0\nIF OFF\nPRINTL maybe\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range r.Diagnostics {
		if diagnostic.Code == "ERA218" {
			t.Fatalf("duplicate const produced ERA218: %+v", r.Diagnostics)
		}
	}
}

func TestExactCaseConstGateUsesDeclaredSpelling(t *testing.T) {
	d := t.TempDir()
	mustWriteFile(t, filepath.Join(d, "emuera.config"), []byte("Ignore case:NO\n"), 0o644)
	mustWriteFile(t, filepath.Join(d, "global.erh"), []byte("#DIM CONST gate = 0\n"), 0o644)
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte("@MAIN\nIF gate\nPRINTL disabled\nENDIF\nRETURN\n"), 0o644)
	r, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(r, "ERA218", 3) {
		t.Fatalf("lowercase exact-case CONST did not disable the branch: %+v", r.Diagnostics)
	}
}
