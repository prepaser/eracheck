package integration

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestSpriteStateResultsUseCertifiedAbsentState(t *testing.T) {
	source := `@MAIN
SPRITEDISPOSE "Asset"
IF SPRITEWIDTH("asset") != 0
PRINTL dead width
ENDIF
IF SPRITEHEIGHT("asset") != 0
PRINTL dead height
ENDIF
IF SPRITEPOSX("asset") != 0
PRINTL dead x
ENDIF
IF SPRITEPOSY("asset") != 0
PRINTL dead y
ENDIF
IF SPRITEMOVE("asset", 1, 2) != 0
PRINTL dead move
ENDIF
SPRITEDISPOSE "Asset"
IF SPRITESETPOS("asset", 1, 2) != 0
PRINTL dead position
ENDIF
`
	for _, options := range []model.Config{{}, {Engine: testEngineEM}, {Engine: testEngine1824}} {
		t.Run(options.Engine, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0644)
			result, err := AnalyzeWithOptions(dir, options)
			if err != nil {
				t.Fatal(err)
			}
			var got []int
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" {
					got = append(got, diagnostic.Line)
				}
			}
			if want := []int{3, 6, 9, 12, 15, 19}; !slices.Equal(got, want) {
				t.Fatalf("ERA200 lines = %v, want %v; diagnostics = %+v", got, want, result.Diagnostics)
			}
		})
	}
}

func TestSpriteStateKeepsLiteralWhitespaceInResourceKeys(t *testing.T) {
	for _, key := range []string{" asset", "asset "} {
		source := fmt.Sprintf("@MAIN\nIF SPRITECREATED(%q)\nSPRITEDISPOSE \"asset\"\nIF SPRITECREATED(%q) == 0\nPRINTL reachable\nENDIF\nENDIF\n", key, key)
		for _, options := range []model.Config{{}, {Engine: testEngineEM}, {Engine: testEngine1824}} {
			t.Run(key+"/"+options.Engine, func(t *testing.T) {
				result := analyzeSource(t, source, options)
				assertNoUnexpectedErrors(t, result)
				if !slices.ContainsFunc(result.Diagnostics, func(diagnostic Diagnostic) bool {
					return diagnostic.Code == "ERA200" && diagnostic.Line == 4 && strings.Contains(diagnostic.Message, "provably false")
				}) {
					t.Fatalf("different sprite IDs were treated as equal: %+v", result.Diagnostics)
				}
			})
		}
	}
}

func TestSpriteStateKeepsModernDotlessAliasesDistinct(t *testing.T) {
	source := `@MAIN
SPRITEDISPOSE "I"
GCREATE 0, 1, 1
SPRITECREATE "I", 0
SPRITEDISPOSE "ı"
IF SPRITECREATED("I")
PRINTL live
ENDIF
`
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(result.Diagnostics, func(diagnostic Diagnostic) bool {
		return diagnostic.Code == "ERA200" && diagnostic.Line == 6
	}) {
		t.Fatalf("dotless sprite alias changed ASCII sprite state: %+v", result.Diagnostics)
	}
}

func TestSpriteStateDoesNotReuseDisposedGraphicsParent(t *testing.T) {
	source := `@MAIN
SPRITEDISPOSE "I"
GCREATE 0, 1, 1
SPRITECREATE "I", 0
GDISPOSE 0
SPRITEDISPOSE "I"
GCREATE 0, 1, 1
IF SPRITECREATED("I")
PRINTL live
ENDIF
`
	for _, options := range []model.Config{{}, {Engine: testEngineEM}, {Engine: testEngine1824}} {
		t.Run(options.Engine, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(dir, options)
			if err != nil {
				t.Fatal(err)
			}
			if slices.ContainsFunc(result.Diagnostics, func(diagnostic Diagnostic) bool {
				return diagnostic.Code == "ERA200" && diagnostic.Line == 8
			}) {
				t.Fatalf("disposed graphics parent incorrectly removed sprite registry entry: %+v", result.Diagnostics)
			}
		})
	}
}

func TestSpriteStateResultUsesCertifiedBranchAndLeavesDynamicStateSilent(t *testing.T) {
	source := `@MAIN
#DIMS USER_NAME
IF !SPRITECREATED("asset")
IF SPRITEWIDTH("asset") != 0
PRINTL dead
ENDIF
ENDIF
USER_NAME '= "asset"
IF SPRITEWIDTH(USER_NAME) != 0
PRINTL live dynamic
ENDIF
SPRITEDISPOSE "other"
SPRITEDISPOSE USER_NAME
IF SPRITEWIDTH("other") != 0
PRINTL live unknown write
ENDIF
`
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0644)
	result, err := AnalyzeWithOptions(dir, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	var got []int
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" {
			got = append(got, diagnostic.Line)
		}
	}
	if !slices.Equal(got, []int{4}) {
		t.Fatalf("Sprite state ERA200 lines = %v, want [4]: %+v", got, result.Diagnostics)
	}
}

func TestSpriteStateResultPreservesEagerPrefixChecks(t *testing.T) {
	source := `@MAIN
IF SPRITEMOVE(TOSTR(1 / 0), 1, 2) != 0
PRINTL live
ENDIF
`
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0644)
	result, err := AnalyzeWithOptions(dir, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 2) {
		t.Fatalf("eager operand failure was lost: %+v", result.Diagnostics)
	}
	if hasDiagnostic(result, "ERA178", 2) {
		t.Fatalf("eager operand fixture has an invalid method contract: %+v", result.Diagnostics)
	}
}

func TestSpriteGetColorAbsentAfterLiteralDisposeAcrossProfiles(t *testing.T) {
	source := `@MAIN
SPRITEDISPOSE "Asset"
IF SPRITEGETCOLOR("asset", 0, 0) != -1
PRINTL dead
ENDIF
`
	for _, options := range []model.Config{{}, {Engine: testEngineEM}, {Engine: testEngine1824}} {
		t.Run(options.Engine, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0644)
			result, err := AnalyzeWithOptions(dir, options)
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA200", 3) {
				t.Fatalf("SPRITEGETCOLOR absent result was not proven: %+v", result.Diagnostics)
			}
		})
	}
}

func TestSpriteGetColorLeavesDynamicArgumentsAndUnknownStateSilent(t *testing.T) {
	source := `@MAIN
#DIMS USER_NAME
#DIM USER_X
USER_NAME '= "asset"
IF SPRITEGETCOLOR(USER_NAME, 0, 0) != -1
PRINTL live dynamic
ENDIF
SPRITEDISPOSE "other"
IF SPRITEGETCOLOR("other", USER_X, 0) != -1
PRINTL live nonliteral
ENDIF
SPRITEDISPOSE USER_NAME
IF SPRITEGETCOLOR("asset", 0, 0) != -1
PRINTL live unknown
ENDIF
IF SPRITEGETCOLOR("missing", 0, 0) != -1
PRINTL live missing state
ENDIF
`
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0644)
	result, err := AnalyzeWithOptions(dir, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" {
			t.Fatalf("uncertified Sprite state produced ERA200 at line %d: %+v", diagnostic.Line, result.Diagnostics)
		}
	}
}

func TestSpriteGetColorAbsentSkipsCoordinateEvaluation(t *testing.T) {
	source := `@MAIN
#DIM USER_ZERO
USER_ZERO = 0
SPRITEDISPOSE "asset"
IF SPRITEGETCOLOR("asset", 1 / USER_ZERO, 0) != -1
PRINTL dead
ENDIF
`
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0644)
	result, err := AnalyzeWithOptions(dir, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	if hasDiagnostic(result, "ERA146", 5) {
		t.Fatalf("absent SPRITEGETCOLOR evaluated skipped coordinate: %+v", result.Diagnostics)
	}
	control := analyzeSource(t, strings.Replace(source, "1 / USER_ZERO", "0", 1), model.Config{})
	assertNoUnexpectedErrors(t, control)
	if !hasDiagnostic(control, "ERA200", 5) {
		t.Fatalf("absent-sprite result control was not proven: %+v", control.Diagnostics)
	}
}
