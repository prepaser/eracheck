package integration

import (
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestCertifiedRangeConditionsThroughAnalyze(t *testing.T) {
	for _, test := range []struct {
		prefix string
		source string
		want   bool
	}{
		{"", "FOR USER_I, 0, 10\nIF USER_I < 0\nPRINTL branch\nENDIF\nNEXT", true},
		{"", "IF ARG\nUSER_I = 0\nELSE\nUSER_I = 9\nENDIF\nIF USER_I < 0\nPRINTL branch\nENDIF", true},
		{"", "IF ARG\nUSER_I = 0\nENDIF\nIF USER_I < 0\nPRINTL branch\nENDIF", false},
		{"", "FOR USER_I, 0, 10\nUSER_I += 1\nIF USER_I < 0\nPRINTL branch\nENDIF\nNEXT", false},
		{"", "USER_I = ARG\nSIF ARG\nGOTO LOOP_BODY\nFOR USER_I, 0, 10\n$LOOP_BODY\nIF USER_I < 0\nPRINTL branch\nENDIF\nNEXT", false},
		{"#DIM TABLE, 3\n", "FOR USER_I, 0, 10\nTABLE:1 = 2\nIF USER_I < 0\nPRINTL branch\nENDIF\nNEXT", true},
		{"", "FOR USER_I, 0, 10\nIF ARG\nCONTINUE\nENDIF\nIF USER_I < 0\nPRINTL branch\nENDIF\nNEXT", true},
		{"", "FOR USER_I, 0, 10\nSIF ARG\nCONTINUE\nIF USER_I < 0\nPRINTL branch\nENDIF\nNEXT", true},
	} {
		dir := t.TempDir()
		text := "@MAIN(ARG)\n#DIM USER_I\n" + test.prefix + test.source + "\n"
		mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(text), 0o644)
		result, err := Analyze(dir)
		if err != nil {
			t.Fatal(err)
		}
		assertNoUnexpectedErrors(t, result)
		for index, line := range strings.Split(text, "\n") {
			if line == "IF USER_I < 0" && era200Lines(result)[index+1] != test.want {
				t.Fatalf("want=%v, %s: %+v", test.want, text, result.Diagnostics)
			}
		}
	}
}

func TestCertifiedRangeThroughSafeStaticCall(t *testing.T) {
	dir := t.TempDir()
	text := "@SAFE\nRETURN\n@MAIN\n#DIM USER_I\nFOR USER_I, 0, 10\nCALL SAFE\nIF USER_I < 0\nPRINTL branch\nENDIF\nNEXT\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(text), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for index, line := range strings.Split(text, "\n") {
		if line == "IF USER_I < 0" && !era200Lines(result)[index+1] {
			t.Fatalf("safe static call discarded FOR range: %+v", result.Diagnostics)
		}
	}
}

func TestForLineageKeepsEngineProfileThroughStaticCall(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(`@TOUCH
RETURN
@MAIN
#DIM USER_I
FOR USER_I, 0, 10
CALL TOUCH
IF USER_I < 0
PRINTL impossible
ENDIF
NEXT
`), 0o644)
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		t.Run(engine, func(t *testing.T) {
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine})
			if err != nil {
				t.Fatal(err)
			}
			if countDiagnostics(result.Diagnostics, "ERA200") != 1 {
				t.Fatalf("FOR range proof lost profile %q: %+v", engine, result.Diagnostics)
			}
		})
	}
}

func TestNestedForLineageKeepsEngineProfileThroughStaticCall(t *testing.T) {
	dir := t.TempDir()
	text := `@TOUCH
RETURN
@MAIN
#DIM USER_I
#DIM USER_J
FOR USER_I, 0, 10
FOR USER_J, 0, 2
PRINTL inner
NEXT
CALL TOUCH
IF USER_I < 0
PRINTL impossible
ENDIF
NEXT
`
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(text), 0o644)
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		t.Run(engine, func(t *testing.T) {
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine})
			if err != nil {
				t.Fatal(err)
			}
			if countDiagnostics(result.Diagnostics, "ERA200") != 1 {
				t.Fatalf("nested FOR range proof lost profile %q: %+v", engine, result.Diagnostics)
			}
		})
	}
}

func TestNestedForBreakLineageKeepsEngineProfile(t *testing.T) {
	dir := t.TempDir()
	text := `@TOUCH
RETURN
@MAIN
#DIM USER_I
#DIM USER_J
FOR USER_I, 0, 10
FOR USER_J, 0, 2
CALL TOUCH
BREAK
NEXT
IF USER_I < 0
PRINTL impossible
ENDIF
NEXT
`
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(text), 0o644)
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		t.Run(engine, func(t *testing.T) {
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine})
			if err != nil {
				t.Fatal(err)
			}
			if countDiagnostics(result.Diagnostics, "ERA200") != 1 {
				t.Fatalf("nested BREAK range proof lost profile %q: %+v", engine, result.Diagnostics)
			}
		})
	}
}

func TestNestedForLineageRejectsOuterMutationAcrossEngineProfiles(t *testing.T) {
	dir := t.TempDir()
	text := `@MAIN
#DIM USER_I
#DIM USER_J
FOR USER_I, 0, 10
FOR USER_J, 0, 2
USER_I = -1
NEXT
IF USER_I < 0
PRINTL possible
ENDIF
NEXT
`
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(text), 0o644)
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		t.Run(engine, func(t *testing.T) {
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine})
			if err != nil {
				t.Fatal(err)
			}
			if countDiagnostics(result.Diagnostics, "ERA200") != 0 {
				t.Fatalf("nested FOR mutation incorrectly preserved range for %q: %+v", engine, result.Diagnostics)
			}
		})
	}
}

func TestRangeRejectsCounterRefMutation(t *testing.T) {
	dir := t.TempDir()
	text := "@MAIN\n#DIM DYNAMIC USER_I\nFOR USER_I, 0, 10\nCALL MUTATE, USER_I\nIF USER_I < 0\nPRINTL branch\nENDIF\nNEXT\nRETURN\n@MUTATE(USER_REF)\n#DIM REF USER_REF,0\nUSER_REF = -1\nRETURN\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(text), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for index, line := range strings.Split(text, "\n") {
		if line != "IF USER_I < 0" {
			continue
		}
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA200" && diagnostic.Line == index+1 && strings.Contains(diagnostic.Message, "provably false") {
				t.Fatalf("counter REF mutation incorrectly preserved FOR range: %+v", result.Diagnostics)
			}
		}
	}
}

func TestModernUnicodeForCounterReportsRangeIndexRisk(t *testing.T) {
	for _, counter := range []string{"Xſ", "Xı"} {
		t.Run(counter, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("Ignore case:YES\n"), 0o644)
			source := "@MAIN\n#DIM " + counter + "\n#DIM USER_A,3\nFOR " + counter + ",0,4\nUSER_A:" + counter + " = 0\nNEXT\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, Encoding: "utf-8"})
			if err != nil {
				t.Fatal(err)
			}
			if got := countDiagnostics(result.Diagnostics, "ERA164"); got != 1 || result.Diagnostics[0].Line != 5 {
				t.Fatalf("modern Unicode FOR counter produced ERA164=%d at diagnostics=%+v", got, result.Diagnostics)
			}
		})
	}
}
