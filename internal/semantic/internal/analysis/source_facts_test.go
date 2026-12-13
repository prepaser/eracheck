package analysis

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestAnalyzeOwnsTypedSourceFacts(t *testing.T) {
	root := t.TempDir()
	source := `@MAIN
#DIM USER_X
USER_X = "bad"
USER_X == 1
IF A < B < C
ENDIF
LOCAL@OTHER:0 = 1
PRINTV ARG:0
PRINTV ARG:1
@WITHARGS(ARG:0)
PRINTV ARG:0
WHILE 0
WEND
FOR I, 1, 1
NEXT
FOR I, 0, 2, 0
NEXT
PRINTFORM @"<tag>"
PRINTFORML {LOCAL@OTHER:0}
FOR LOCAL:LOCAL:0, 1, 1
NEXT
FOR LOCAL:0, 1, 1
NEXT
`
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, Engine: "emuera-em", TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	codes := map[string][]int{}
	for _, candidate := range result.Candidates {
		codes[candidate.Code] = append(codes[candidate.Code], candidate.At.Line)
	}
	for code, want := range map[string][]int{
		"ERA148": {3}, "ERA211": {4}, "ERA197": {5}, "ERA199": {8}, "ERA157": {12},
		"ERA161": {14, 22}, "ERA147": {16},
	} {
		if !slices.Equal(codes[code], want) {
			t.Errorf("%s lines = %v, want %v; candidates = %#v", code, codes[code], want, result.Candidates)
		}
	}
	for _, candidate := range result.Candidates {
		if candidate.At.Line == 7 {
			t.Fatalf("explicit local scope produced diagnostic: %#v", candidate)
		}
	}
}

func TestAssignmentTypeDoesNotUseBuiltinForForwardUserFunction(t *testing.T) {
	tests := []struct {
		name       string
		source     string
		wantERA148 bool
	}{
		{
			name: "forward numeric shadow",
			source: `@MAIN
#DIM USER_N
USER_N = TOSTR()
@TOSTR
#FUNCTION
RETURNF 1
`,
		},
		{
			name: "builtin string target",
			source: `@MAIN
#DIMS USER_S
USER_S = TOSTR(1)
`,
		},
		{
			name:       "builtin string numeric mismatch",
			source:     "@MAIN\n#DIM USER_N\nUSER_N = TOSTR(1)\n",
			wantERA148: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(test.source), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{
				Root: root, TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
			})
			if err != nil {
				t.Fatal(err)
			}
			result := Analyze(loaded.Project, model.Config{})
			found := false
			for _, candidate := range result.Candidates {
				found = found || candidate.Code == "ERA148"
			}
			if found != test.wantERA148 {
				t.Fatalf("ERA148 = %v, want %v; candidates = %#v", found, test.wantERA148, result.Candidates)
			}
		})
	}
}

func TestNumericAssignmentSyntaxDoesNotTreatRawStringAsExpression(t *testing.T) {
	root := t.TempDir()
	write := func(name, source string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("emuera.config", "Whitespace includes full-width space:NO\n")
	write(semanticTestFile, "@MAIN\n#DIM USER_X\n#DIMS USER_S\nUSER_X = (1\nUSER_X = 1　+　2\nUSER_S = ,ゝ\"´ (⌒\n")
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, Engine: "emuera-em", TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{Engine: "emuera-em"})
	lines := map[int]string{}
	for _, candidate := range append(loaded.Candidates, result.Candidates...) {
		if candidate.Code == "ERA155" || candidate.Code == "ERA159" {
			lines[candidate.At.Line] = candidate.Code
		}
	}
	if !reflect.DeepEqual(lines, map[int]string{4: "ERA159", 5: "ERA159"}) {
		t.Fatalf("syntax diagnostics = %#v; frontend=%#v semantic=%#v", lines, loaded.Candidates, result.Candidates)
	}
}

func TestFormattedStringDoesNotProduceContinuousComparison(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nCALL HTMLPRINTW(@\"{HTMLFONT(\\\"<b>text</b>\\\", 0)}\")\n"
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range Analyze(loaded.Project, model.Config{}).Candidates {
		if candidate.Code == "ERA197" {
			t.Fatalf("formatted string produced ERA197: %#v", candidate)
		}
	}
}

func TestAnalyzeOwnsLoopCounterReuse(t *testing.T) {
	root := t.TempDir()
	source := `@MAIN
REPEAT 2
REPEAT 2
REND
REND
FOR COUNT:1, 0, 2
FOR COUNT:1, 0, 2
NEXT
NEXT
FOR COUNT:I, 0, 2
FOR COUNT:I, 0, 2
NEXT
NEXT
`
	if err := os.WriteFile(filepath.Join(root, semanticTestFile), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	var lines []int
	for _, candidate := range result.Candidates {
		if candidate.Code == "ERA180" {
			lines = append(lines, candidate.At.Line)
		}
	}
	if !slices.Equal(lines, []int{3, 7}) {
		t.Fatalf("ERA180 lines = %v; candidates = %#v", lines, result.Candidates)
	}
}
