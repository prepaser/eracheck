package integration

import (
	"path/filepath"
	"testing"
)

func TestCertifiedCharacterCountPostFeedsExactStaticCall(t *testing.T) {
	dir := t.TempDir()
	source := `@RESET
DELALLCHARA
ADDVOIDCHARA
RETURN
@MAIN
CALL RESET
IF CHARANUM != 1
ENDIF
`
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !era200Lines(result)[7] {
		t.Fatalf("missing exact character call diagnostic: %#v", result.Diagnostics)
	}
}

func TestCharacterCountPostAuthenticatesDefiniteOptionalCall(t *testing.T) {
	for _, test := range []struct {
		name, call, body string
		wantDead         bool
	}{
		{"optional", "TRYCALL RESET", "DELALLCHARA\nADDVOIDCHARA", true},
		{"default", "CALL RESET", "DELALLCHARA\nADDDEFCHARA", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			source := "@RESET\n" + test.body + "\nRETURN\n@MAIN\n" + test.call + "\nDELCHARA 1\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
			result, err := Analyze(dir)
			if err != nil {
				t.Fatal(err)
			}
			got := hasDiagnostic(result, "ERA156", 7)
			if got != test.wantDead {
				t.Fatalf("character post diagnostic=%v, want %v: %#v", got, test.wantDead, result.Diagnostics)
			}
		})
	}
}

func TestCertifiedCharacterCountPostFeedsSlotCheck(t *testing.T) {
	dir := t.TempDir()
	source := "@RESET\nDELALLCHARA\nADDVOIDCHARA\nRETURN\n@MAIN\nCALL RESET\nDELCHARA 1\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA156", 7) {
		t.Fatalf("missing exact character slot diagnostic: %#v", result.Diagnostics)
	}
}
