package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestResourceLifecycleKeepsOnlyCertifiedLiteralState(t *testing.T) {
	dir := t.TempDir()
	source := `@MAIN
MAP_RELEASE "m"
IF MAP_EXIST("m")
PRINTL unreachable
ENDIF
MAP_CREATE "m"
IF !MAP_EXIST("m")
PRINTL unreachable
ENDIF
MAP_RELEASE "other"
IF MAP_EXIST("m")
PRINTL reachable
ENDIF
`
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	conditions := map[int]string{}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" {
			conditions[diagnostic.Line] = diagnostic.Message
		}
	}
	if conditions[3] != "condition is provably false from abstract data flow" ||
		conditions[7] != "condition is provably false from abstract data flow" ||
		conditions[11] != "condition is provably true from abstract data flow" {
		t.Fatalf("resource lifecycle diagnostics = %#v", result.Diagnostics)
	}
}

func TestGroupedLastResourceArgument(t *testing.T) {
	dir := t.TempDir()
	source := `@MAIN
GCREATE 0,10,(10)
IF GCREATED(0)==0
PRINTL unreachable
ENDIF
CALL WORK
IF XML_EXIST("x")==0
PRINTL unreachable
ENDIF
RETURN
@WORK
XML_DOCUMENT "x",("<d/>")
RETURN
`
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0600)
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, d := range result.Diagnostics {
		if d.Code == "ERA200" {
			lines = append(lines, d.Line)
		}
	}
	if !slices.Equal(lines, []int{3, 7}) {
		t.Fatalf("resource checks: %+v", result.Diagnostics)
	}
}

func TestInvalidResourceArgumentsDoNotCreateState(t *testing.T) {
	dir := t.TempDir()
	source := `@MAIN
#LOCALSSIZE 1
GCREATE 3, LOCALS:0, 1
IF GCREATED(3) == 0
PRINTL runtime failure leaves state unknown
ENDIF
RETURN
`
	if err := os.WriteFile(filepath.Join(dir, testMainFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	var contractError bool
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA178" && diagnostic.Line == 3 {
			contractError = true
		}
		if diagnostic.Code == "ERA200" && diagnostic.Line == 4 {
			t.Fatalf("invalid GCREATE established graphics state: %#v", result.Diagnostics)
		}
	}
	if !contractError {
		t.Fatalf("missing GCREATE type error: %#v", result.Diagnostics)
	}
}
