package analysis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func analyzeOrdinaryCommandSource(t *testing.T, source string, config model.Config) model.SemanticResult {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	return Analyze(loaded.Project, config)
}

func hasOrdinaryCommandCandidate(result model.SemanticResult, line int, text string) bool {
	for _, candidate := range result.Candidates {
		if candidate.At.Line == line && strings.Contains(candidate.Message, text) {
			return true
		}
	}
	return false
}

func hasOrdinaryRuntimeCheck(result model.SemanticResult, line int, text string) bool {
	for _, check := range result.RuntimeChecks {
		if !check.Suppressed && check.Candidate.At.Line == line && strings.Contains(check.Candidate.Message, text) {
			return true
		}
	}
	return false
}

func TestPrintImageChecksTypedAlternateArguments(t *testing.T) {
	result := analyzeOrdinaryCommandSource(t, "@MAIN\n#DIM USER_N\n#DIMS USER_S\nPRINT_IMG \"main\", USER_N, USER_S\n", model.Config{World: "closed"})
	if !hasOrdinaryCommandCandidate(result, 4, "PRINT_IMG argument 3") {
		t.Fatalf("typed alternate argument was accepted: %#v", result.Candidates)
	}
}

func TestSetBackgroundColorChecksComponentRanges(t *testing.T) {
	result := analyzeOrdinaryCommandSource(t, "@MAIN\nSETBGCOLOR -1, 0, 0\nSETBGCOLOR 0, 256, 0\nSETBGCOLOR 0, 0, 300\n", model.Config{})
	for line := 2; line <= 4; line++ {
		if !hasOrdinaryCommandCandidate(result, line, "SETBGCOLOR argument") {
			t.Fatalf("missing SETBGCOLOR range diagnostic on line %d: %#v", line, result.Candidates)
		}
	}
}

func TestVarsizeRejectsMissingNameInClosedWorld(t *testing.T) {
	result := analyzeOrdinaryCommandSource(t, "@MAIN\n#DIM USER_N\nVARSIZE USER_N\nVARSIZE MISSING\n", model.Config{World: "closed"})
	if hasOrdinaryCommandCandidate(result, 3, "VARSIZE requires an array") {
		t.Fatalf("default one-element array was rejected: %#v", result.Candidates)
	}
	if !hasOrdinaryCommandCandidate(result, 4, "VARSIZE cannot name an undeclared variable") {
		t.Fatalf("missing VARSIZE name was accepted: %#v", result.Candidates)
	}
}

func TestVarsizeDimensionFollowsRuntimeConfig(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "global.erh"), []byte("#DIM USER_A, 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte("@MAIN\n#DIM USER_N\nUSER_N = VARSIZE(\"USER_A\", 1)\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"}); !hasOrdinaryCommandCandidate(result, 3, "cannot select a dimension") && !hasOrdinaryRuntimeCheck(result, 3, "cannot select a dimension") {
		t.Fatalf("zero-based VARSIZE accepted dimension equal to rank: candidates=%#v checks=%#v", result.Candidates, result.RuntimeChecks)
	}
	facts := loaded.Project.LoaderFacts()
	facts.Runtime.VarsizeDimConfig = model.TriEnabled
	result := Analyze(loaded.Project.WithLoaderFacts(facts), model.Config{Engine: "emuera-em"})
	if hasOrdinaryCommandCandidate(result, 3, "cannot select a dimension") || hasOrdinaryRuntimeCheck(result, 3, "cannot select a dimension") {
		t.Fatalf("ERD-compatible VARSIZE rejected one-based dimension: candidates=%#v checks=%#v", result.Candidates, result.RuntimeChecks)
	}
	facts.Runtime.Engine = "common"
	facts.Runtime.VarsizeDimConfig = model.TriUnknown
	result = Analyze(loaded.Project.WithLoaderFacts(facts), model.Config{Engine: "common"})
	if hasOrdinaryCommandCandidate(result, 3, "cannot select a dimension") || hasOrdinaryRuntimeCheck(result, 3, "cannot select a dimension") {
		t.Fatalf("ambiguous VARSIZE setting produced a boundary diagnostic: candidates=%#v checks=%#v", result.Candidates, result.RuntimeChecks)
	}
}

func TestForRejectsCharacterDataCounter(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "global.erh"), []byte("#DIM CHARADATA USER_C, 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte("@MAIN\nFOR USER_C, 0, 1\nNEXT\nFOR CFLAG, 0, 1\nNEXT\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	if !hasOrdinaryCommandCandidate(result, 2, "FOR requires a mutable numeric variable target") {
		t.Fatalf("CHARADATA counter was accepted: %#v", result.Candidates)
	}
	if !hasOrdinaryCommandCandidate(result, 4, "FOR requires a mutable numeric variable target") {
		t.Fatalf("system character counter was accepted: %#v", result.Candidates)
	}
}

func TestSplitAcceptsDefaultOneElementStringArray(t *testing.T) {
	result := analyzeOrdinaryCommandSource(t, "@MAIN\n#DIMS USER_TEXT\nSPLIT \"a\", \",\", USER_TEXT\n", model.Config{})
	if hasOrdinaryCommandCandidate(result, 3, "SPLIT argument 3") {
		t.Fatalf("default one-element string array was rejected: %#v", result.Candidates)
	}
}

func TestArrayRemoveCountZeroFollowsRuntimeProfile(t *testing.T) {
	source := "@MAIN\n#DIM USER_A, 3\nARRAYREMOVE USER_A, 99, 0\n"
	for _, test := range []struct {
		engine string
		want   bool
	}{
		{engine: "common"},
		{engine: "emuera-em", want: true},
		{engine: "emuera-1824"},
	} {
		result := analyzeOrdinaryCommandSource(t, source, model.Config{Engine: test.engine})
		if got := hasOrdinaryCommandCandidate(result, 3, "ARRAYREMOVE start index is outside"); got != test.want {
			t.Fatalf("engine %s: zero-count start diagnostic=%t, want %t: %#v", test.engine, got, test.want, result.Candidates)
		}
	}
}

func TestArraySortSkipsRangeWhenCountIsZero(t *testing.T) {
	result := analyzeOrdinaryCommandSource(t, "@MAIN\n#DIM USER_A, 3\nARRAYSORT USER_A, FORWARD, 99, 0\n", model.Config{})
	if hasOrdinaryCommandCandidate(result, 3, "ARRAYSORT start index is outside") {
		t.Fatalf("zero-count out-of-range start was diagnosed: %#v", result.Candidates)
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		result := analyzeOrdinaryCommandSource(t, "@MAIN\n#DIM USER_A, 3\nARRAYSORT USER_A, FORWARD, -1, 0\n", model.Config{Engine: engine})
		if !hasOrdinaryCommandCandidate(result, 3, "ARRAYSORT argument 3 cannot be negative") {
			t.Fatalf("engine %s: negative zero-count start was accepted: %#v", engine, result.Candidates)
		}
	}
}

func TestArrayCopyRejectsMissingLiteralSourceInClosedWorld(t *testing.T) {
	result := analyzeOrdinaryCommandSource(t, "@MAIN\n#DIM USER_A, 3\nARRAYCOPY \"MISSING\", \"USER_A\"\n", model.Config{World: "closed"})
	if !hasOrdinaryCommandCandidate(result, 3, "ARRAYCOPY source names an undeclared variable") {
		t.Fatalf("missing ARRAYCOPY source was accepted: %#v", result.Candidates)
	}
}
