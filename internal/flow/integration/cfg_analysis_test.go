package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestExactDynamicNonReturningCallPrunesFollowingEdge(t *testing.T) {
	dir := t.TempDir()
	source := `@STOP
QUIT
@PROVEN
#DIMS USER_TARGET
#DIM USER_X
USER_TARGET '= "STOP"
USER_X = 0
CALLFORM %USER_TARGET%
PRINTV 1 / USER_X
@UNKNOWN
#DIMS USER_TARGET
USER_TARGET '= "MISSING"
CALLFORM %USER_TARGET%
PRINTL reachable
`
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	warnings := map[int]bool{}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Line == 9 && diagnostic.Code != "ERA200" {
			t.Fatalf("unreachable statement diagnostic = %#v", diagnostic)
		}
		if diagnostic.Code == "ERA200" {
			warnings[diagnostic.Line] = true
		}
	}
	if !warnings[9] || warnings[14] {
		t.Fatalf("ERA200 lines = %v, diagnostics = %#v", warnings, result.Diagnostics)
	}
}

func TestExactDynamicPureCallPreservesRelevantFacts(t *testing.T) {
	dir := t.TempDir()
	source := `@PURE
RETURN
@PROVEN
#DIMS USER_TARGET
#DIM USER_X
USER_TARGET '= "PURE"
USER_X = 0
CALLFORM %USER_TARGET%
IF USER_X
PRINTL never
ENDIF
@UNKNOWN
#DIMS USER_TARGET
#DIM USER_X
USER_TARGET '= "MISSING"
USER_X = 0
CALLFORM %USER_TARGET%
IF USER_X
PRINTL maybe
ENDIF
`
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	warnings := map[int]bool{}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" {
			warnings[diagnostic.Line] = true
		}
	}
	if !warnings[9] || warnings[19] {
		t.Fatalf("ERA200 lines = %v, diagnostics = %#v", warnings, result.Diagnostics)
	}
}

func TestBraceFormSummaryProduction(t *testing.T) {
	dir := t.TempDir()
	source := `@STOP
QUIT
@PROVEN
#DIMS USER_TARGET
USER_TARGET '= "STOP"
CALLFORM {USER_TARGET}
PRINTL unreachable
`
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, diagnostic := range result.Diagnostics {
		found = found || diagnostic.Code == "ERA200" && diagnostic.Line == 7
	}
	if !found {
		t.Fatalf("brace FORM summary did not prove unreachable code: %#v", result.Diagnostics)
	}
}

func TestCFGSeparatesFunctionBoundariesFromCommentsAndIntentionalDeadBlocks(t *testing.T) {
	dir := t.TempDir()
	source := `@FIRST
IF FLAG:0
RETURN
ELSE
RETURN
ENDIF
RETURN

; function divider
@SECOND
PRINTL reachable second function
IF 0 == 1
PRINTL intentionally disabled
ENDIF
[SKIPSTART]
PRINTL retained disabled source
[SKIPEND]
@THIRD
RETURN
`
	if err := os.WriteFile(filepath.Join(dir, "boundary.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	warnings := map[int]bool{}
	infos := map[int]bool{}
	for _, diagnostic := range result.Diagnostics {
		switch diagnostic.Code {
		case "ERA200":
			warnings[diagnostic.Line] = true
		case "ERA201", "ERA217":
			infos[diagnostic.Line] = true
		}
	}
	for _, line := range []int{7} {
		if !warnings[line] {
			t.Fatalf("missing ERA200 at line %d: %+v", line, result.Diagnostics)
		}
	}
	for _, line := range []int{6, 8, 9, 10, 11, 14, 18} {
		if warnings[line] {
			t.Fatalf("unexpected ERA200 at structural or non-source line %d: %+v", line, result.Diagnostics)
		}
	}
	if !infos[13] || !infos[15] || result.Warnings != 1 || result.Infos != 2 {
		t.Fatalf("expected literal dead code warnings and one SKIP info: %+v", result.Diagnostics)
	}
}

func TestCFGGroupsUnreachableRegionsAndRejectsNonliteralGates(t *testing.T) {
	dir := t.TempDir()
	source := `@MAIN
RETURN
PRINTL first
; divider
PRINTL second
@NONLITERAL
IF 0 && FLAG
PRINTL short-circuited
ENDIF
`
	if err := os.WriteFile(filepath.Join(dir, "regions.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(dir, model.Config{Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if result.Warnings != 2 || result.Infos != 0 {
		t.Fatalf("diagnostics = %+v", result.Diagnostics)
	}
	if result.Diagnostics[0].Code != "ERA200" || result.Diagnostics[0].Line != 3 ||
		!strings.Contains(result.Diagnostics[0].Message, "2 executable statements") ||
		result.Diagnostics[1].Code != "ERA200" || result.Diagnostics[1].Line != 8 {
		t.Fatalf("diagnostics = %+v", result.Diagnostics)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Proof == nil || diagnostic.Proof.Kind != "rule" {
			t.Fatalf("missing region proof: %+v", result.Diagnostics)
		}
	}
}
