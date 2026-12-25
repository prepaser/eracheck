package integration

import (
	"testing"
)

func TestCertifiedCharacterCountPostFeedsExactStaticCall(t *testing.T) {
	source := `@RESET
DELALLCHARA
ADDVOIDCHARA
RETURN
@MAIN
CALL RESET
IF CHARANUM != 1
ENDIF
`
	result := analyzeMain(t, []byte(source), 0o644, Options{})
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
			source := "@RESET\n" + test.body + "\nRETURN\n@MAIN\n" + test.call + "\nDELCHARA 1\n"
			result := analyzeMain(t, []byte(source), 0o644, Options{})
			got := hasDiagnostic(result, "ERA156", 7)
			if got != test.wantDead {
				t.Fatalf("character post diagnostic=%v, want %v: %#v", got, test.wantDead, result.Diagnostics)
			}
		})
	}
}

func TestCertifiedCharacterCountPostFeedsSlotCheck(t *testing.T) {
	source := "@RESET\nDELALLCHARA\nADDVOIDCHARA\nRETURN\n@MAIN\nCALL RESET\nDELCHARA 1\n"
	result := analyzeMain(t, []byte(source), 0o644, Options{})
	if !hasDiagnostic(result, "ERA156", 7) {
		t.Fatalf("missing exact character slot diagnostic: %#v", result.Diagnostics)
	}
}
