package integration

import (
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestGraphicsRuntimeResourceProofTracksEarlierSiblingCalls(t *testing.T) {
	root := t.TempDir()
	source := `@MAIN
GCREATE 0, 10, 10
USER_VALUE = GDISPOSE(0) + GSETFONT(0, "Arial")
GCREATE 0, 10, 10
USER_VALUE = GSETFONT(0, "Arial") + GDISPOSE(0)
RETURN
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA178" && diagnostic.Line == 3 {
			t.Fatalf("reported a check reached after an earlier sibling release: %+v", result.Diagnostics)
		}
	}
	found := false
	for _, diagnostic := range result.Diagnostics {
		found = found || diagnostic.Code == "ERA178" && diagnostic.Line == 5
	}
	if !found {
		t.Fatalf("suppressed a check reached before the later sibling release: %+v", result.Diagnostics)
	}
}

func TestGraphicsRuntimeResourceProofRespectsSiblingBranchGuards(t *testing.T) {
	root := t.TempDir()
	source := `@MAIN
#DIM USER_CONDITION
GCREATE 0, 10, 10
USER_VALUE = USER_CONDITION ? GDISPOSE(0) # GSETFONT(0, "Arial")
GCREATE 0, 10, 10
USER_VALUE = USER_CONDITION ? (GDISPOSE(0) + GSETFONT(0, "Arial")) # 0
RETURN
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	opposite, same := false, false
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code != "ERA178" {
			continue
		}
		opposite = opposite || diagnostic.Line == 4
		same = same || diagnostic.Line == 6
	}
	if !opposite {
		t.Fatalf("suppressed a check in the branch opposite an earlier release: %+v", result.Diagnostics)
	}
	if same {
		t.Fatalf("reported a check following a release in the same branch: %+v", result.Diagnostics)
	}
}

func TestGraphicsRuntimeResourceProofRejectsConditionalPrefixMutation(t *testing.T) {
	root := t.TempDir()
	source := `@MAIN
#DIM USER_CONDITION
GCREATE 0, 10, 10
USER_VALUE = (USER_CONDITION ? GDISPOSE(0) # 0) + GSETFONT(0, "Arial")
RETURN
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA178" && diagnostic.Line == 4 {
			t.Fatalf("reported a check after a conditionally executed release: %+v", result.Diagnostics)
		}
	}
}

func TestGraphicsRuntimeResourceProofUsesNativeBinaryOrder(t *testing.T) {
	root := t.TempDir()
	source := `@MAIN
#DIM USER_N
GCREATE 0, 10, 10
USER_N = GSETFONT(0, "Arial") / GDISPOSE(0)
GCREATE 0, 10, 10
USER_N = GDISPOSE(0) / GSETFONT(0, "Arial")
RETURN
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	before, after := false, false
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code != "ERA178" {
			continue
		}
		before = before || diagnostic.Line == 4
		after = after || diagnostic.Line == 6
	}
	if before {
		t.Fatalf("reported a check after the right operand released its resource: %+v", result.Diagnostics)
	}
	if !after {
		t.Fatalf("suppressed a check evaluated before the left operand release: %+v", result.Diagnostics)
	}
}

func TestGraphicsRuntimeResourceProofChecksBeforeLaterActualMutation(t *testing.T) {
	root := t.TempDir()
	source := `@MAIN
#DIM USER_VALUE
GCREATE 0, 10, 10
USER_VALUE = GSETFONT(0, GDISPOSE(0))
RETURN
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA178", 4) {
		t.Fatalf("resource check was suppressed by a later optional-argument mutation: %+v", result.Diagnostics)
	}
}

func TestRuntimeChecksCarryStateAcrossExpressionOperands(t *testing.T) {
	cases := []struct {
		name  string
		value string
		delta string
		want  bool
	}{
		{name: "increment makes RHS live", value: "0", delta: "++", want: true},
		{name: "decrement makes RHS dead", value: "1", delta: "--", want: false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			for _, level := range []string{"medium", "heavy", "full"} {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_N\n#DIM USER_RESULT\nUSER_N = " + test.value + "\nUSER_RESULT = USER_N" + test.delta + " + (USER_N && XML_REPLACE(\"missing\", \"[\"))\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: level})
				if err != nil {
					t.Fatal(err)
				}
				got := hasDiagnostic(result, "ERA178", 5)
				if got != test.want {
					t.Fatalf("%s: ERA178 = %v, want %v: %+v", level, got, test.want, result.Diagnostics)
				}
			}
		})
	}
}
