package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"path/filepath"
	"strings"
	"testing"
)

func TestInvocationForCallMarksOnlyDefiniteStaticTryCall(t *testing.T) {
	base := flowcall.Call{
		Target: "TARGET", Op: "TRYCALL", Source: true, Optional: true,
		TargetDefined: true, TargetDefinite: true,
	}
	tests := []struct {
		name   string
		mutate func(*flowcall.Call)
		want   bool
	}{
		{"definite static", nil, true},
		{"undefined", func(value *flowcall.Call) { value.TargetDefined = false }, false},
		{"conditional", func(value *flowcall.Call) { value.TargetDefinite = false }, false},
		{"ambiguous", func(value *flowcall.Call) { value.TargetAmbiguous = true }, false},
		{"target mismatch", func(value *flowcall.Call) { value.Target = "OTHER" }, false},
		{"non-source", func(value *flowcall.Call) { value.Source = false }, false},
		{"normal call", func(value *flowcall.Call) { value.Op, value.Optional = "CALL", false }, false},
		{"tryccall", func(value *flowcall.Call) { value.Op = "TRYCCALL" }, true},
		{"trycall form", func(value *flowcall.Call) { value.Op = "TRYCALLFORM" }, true},
		{"trycall list", func(value *flowcall.Call) { value.Op = "TRYCALLLIST" }, false},
		{"tail jump", func(value *flowcall.Call) { value.Op = "TRYJUMP" }, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			current := base
			if test.mutate != nil {
				test.mutate(&current)
			}
			got := flowcall.InvocationForCall(current, "TARGET").DefinitelyPresent
			if got != test.want {
				t.Fatalf("definitelyPresent=%v, want %v", got, test.want)
			}
		})
	}
}

func TestUncertainOptionalCallDoesNotRestoreGlobalOrReference(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testGlobalFile), []byte("#DIM GLOBAL USER_G\n"), 0o600)
	source := `@MAIN
#DIM USER_X
#DIMS USER_NAME
USER_G = 0
USER_X = 0
USER_NAME '= "SET_" + TOSTR(RAND:2)
TRYCALLFORM %USER_NAME%, USER_X
IF USER_G != 1
ENDIF
IF USER_X != 1
ENDIF
RETURN
@SET_0(USER_REF)
#DIM REF USER_REF
USER_G = 1
USER_REF = 1
RETURN
@SET_1(USER_REF)
#DIM REF USER_REF
RETURN
`
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && (diagnostic.Line == 8 || diagnostic.Line == 10) {
			t.Fatalf("optional post restored state at line %d: %#v", diagnostic.Line, result.Diagnostics)
		}
	}
	control := strings.Replace(source, "TRYCALLFORM %USER_NAME%, USER_X", "CALL SET_0, USER_X", 1)
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(control), 0o600)
	result, err = Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if !hasDiagnostic(result, "ERA200", 8) {
		t.Fatalf("definite call did not establish the global post-state: %#v", result.Diagnostics)
	}
}

func TestDefinitelyPresentOptionalNonReturningCallsStopFollowingDiagnostics(t *testing.T) {
	for _, test := range []struct {
		name, call string
		catch      bool
	}{
		{name: "trycall", call: "TRYCALL STOP"},
		{name: "tryccall", call: "TRYCCALL STOP", catch: true},
		{name: "trycall form", call: "TRYCALLFORM STOP"},
		{name: "tryjump", call: "TRYJUMP STOP"},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := test.call + "\n"
			if test.catch {
				body += "CATCH\nPRINTL catch\nENDCATCH\n"
			}
			body += "PRINTV 1 / 0\nRETURN\n"
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@STOP\nWHILE 1\nWEND\n@MAIN\n"+body), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{AnalysisLevel: "full", Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			if countResultDiagnostics(result, "ERA146") != 0 {
				t.Fatalf("definitely-present %s left an unreachable division diagnostic: %+v", test.name, result.Diagnostics)
			}
		})
	}
}

func TestUncertainTryCallTargetsDoNotRestoreCharacterPost(t *testing.T) {
	tests := []struct {
		name   string
		source string
		line   int
	}{
		{"undefined", "@MAIN\nTRYCALL MISSING\nIF CHARANUM != 0\nENDIF\n", 3},
		{"duplicate", "@RESET\nDELALLCHARA\nADDVOIDCHARA\nRETURN\n@RESET\nDELALLCHARA\nADDVOIDCHARA\nRETURN\n@MAIN\nTRYCALL RESET\nIF CHARANUM != 0\nENDIF\n", 11},
		{"conditional", "[IF_DISABLED]\n@RESET\nDELALLCHARA\nADDVOIDCHARA\nRETURN\n[ENDIF]\n@MAIN\nTRYCALL RESET\nIF CHARANUM != 0\nENDIF\n", 10},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(test.source), 0o600)
			result, err := Analyze(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && diagnostic.Line == test.line {
					t.Fatalf("uncertain target restored character post at line %d: %#v", diagnostic.Line, result.Diagnostics)
				}
			}
		})
	}
}

func TestMissingTryCallFDoesNotProveRuntimeFailureInOpenWorld(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(`@MAIN
#DIM USER_Z
USER_Z = 0
TRYCALLF MISSING, 1 / USER_Z
RETURN
`), 0o600)
	closed, err := AnalyzeWithOptions(dir, model.Config{World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if countResultDiagnostics(closed, "ERA146") != 0 {
		t.Fatalf("closed-world missing TRYCALLF evaluated a runtime argument: %+v", closed.Diagnostics)
	}
	open, err := AnalyzeWithOptions(dir, model.Config{World: "open"})
	if err != nil {
		t.Fatal(err)
	}
	if countResultDiagnostics(open, "ERA146") != 0 {
		t.Fatalf("open-world missing TRYCALLF proved failure for a target that may be absent: %+v", open.Diagnostics)
	}
}

func TestMissingTryCallFStillChecksLoadTimeLiteralArguments(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(`@MAIN
TRYCALLF MISSING, 1 / 0
RETURN
`), 0o600)
	result, err := AnalyzeWithOptions(dir, model.Config{World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if countResultDiagnostics(result, "ERA146") == 0 {
		t.Fatalf("load-time literal argument failure was lost: %+v", result.Diagnostics)
	}
}

func TestAbsentOptionalCallPreservesFactsRegardlessOfActualShape(t *testing.T) {
	for _, command := range []string{"TRYCALL", "TRYJUMP", "TRYCALLFORM", "TRYJUMPFORM"} {
		for _, actual := range []string{"USER_X+1", "USER_A:USER_X", "++USER_X", "ABS(USER_X)"} {
			source := "@MAIN\n#DIM USER_X\n#DIM USER_A,3\nUSER_X=0\n" + command + " MISSING," + actual + "\nIF USER_X != 0\nPRINTL unexpected\nENDIF\nRETURN\n"
			for _, world := range []string{"closed", "open"} {
				result := analyzeSource(t, source, model.Config{World: world, AnalysisLevel: "full"})
				if got := hasDiagnostic(result, "ERA200", 6); got != (world == "closed") {
					t.Errorf("%s %s %s: %+v", world, command, actual, result.Diagnostics)
				}
			}
		}
	}
}

func TestMissingTryCallFormFSkipsRuntimeArgumentsAfterTargetEvaluation(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(`@MAIN
#DIM USER_Z
USER_Z = 0
TRYCALLFORMF %"MISSING"%, 1 / USER_Z
RETURN
`), 0o600)
	closed, err := AnalyzeWithOptions(dir, model.Config{World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if countResultDiagnostics(closed, "ERA146") != 0 {
		t.Fatalf("closed-world missing TRYCALLFORMF evaluated runtime arguments: %+v", closed.Diagnostics)
	}
	open, err := AnalyzeWithOptions(dir, model.Config{World: "open"})
	if err != nil {
		t.Fatal(err)
	}
	if countResultDiagnostics(open, "ERA146") != 0 {
		t.Fatalf("open-world missing TRYCALLFORMF proved failure for a target that may be absent: %+v", open.Diagnostics)
	}
}

func countResultDiagnostics(result flowreport.Result, code string) int {
	count := 0
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == code {
			count++
		}
	}
	return count
}
