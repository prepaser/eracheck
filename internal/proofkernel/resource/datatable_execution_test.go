package resource

import (
	"fmt"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type dataTableExecutionReader struct{ lines []source.Line }

func (r dataTableExecutionReader) FileCount() int                   { return 1 }
func (r dataTableExecutionReader) FileIdentity(int) string          { return "MAIN.ERB" }
func (r dataTableExecutionReader) FileLineCount(int) int            { return len(r.lines) }
func (r dataTableExecutionReader) FileLine(_, line int) source.Line { return r.lines[line] }

func TestDataTableExecutionOrderedDefaults(t *testing.T) {
	for _, test := range []struct {
		name, options, kind string
		initial             int
		writes              map[string]int
	}{
		{"wrong type", `DT_COLUMN_OPTIONS "d","id",DEFAULT,"bad"`, "type", 1, nil},
		{"zero after write", `DT_COLUMN_OPTIONS "d","id",DEFAULT,--USER_N,DEFAULT,1/USER_N`, "zero", 1, map[string]int{"USER_N": 0}},
		{"zero within written value", `DT_COLUMN_OPTIONS "d","id",DEFAULT,(--USER_N)+1/USER_N`, "zero", 1, map[string]int{"USER_N": 0}},
		{"successful write", `DT_COLUMN_OPTIONS "d","id",DEFAULT,--USER_N,DEFAULT,1/USER_N`, "", 2, map[string]int{"USER_N": 1}},
		{"prior zero", `DT_COLUMN_OPTIONS "d","id",DEFAULT,1/USER_N,DEFAULT,"bad"`, "zero", 0, nil},
		{"write then wrong type", `DT_COLUMN_OPTIONS "d","id",DEFAULT,--USER_N,DEFAULT,"bad"`, "type", 2, map[string]int{"USER_N": 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			texts := []string{"@MAIN", "#DIM USER_N", `DT_RELEASE "d"`, `DT_CREATE "d"`, test.options, "RETURN"}
			lines := make([]source.Line, len(texts))
			for i, text := range texts {
				lines[i] = source.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			names, options := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
			catalog := source.CompileDeclarationSnapshot(dataTableExecutionReader{lines: lines}, names)
			availability := source.CompileFunctionAvailability(catalog, options)
			plan, ok := PrepareDataTableExecution(catalog, availability, "MAIN", "MAIN.ERB:1:@MAIN", value.EngineEmueraEM, names, options)
			if !ok {
				t.Fatal("source was rejected")
			}
			execution, ok := plan.New()
			if !ok {
				t.Fatal("execution was rejected")
			}
			for _, statement := range []uint64{3, 4} {
				if outcome := execution.Step(statement, map[string]int{"USER_N": test.initial}); outcome.Completion != expr.CompletionNormal {
					t.Fatalf("statement %d was rejected", statement)
				}
			}
			outcome := execution.Step(5, map[string]int{"USER_N": test.initial})
			expected := expr.CompletionNormal
			if test.kind != "" {
				expected = expr.CompletionFailed
			}
			if outcome.Completion != expected || string(outcome.Failure) != test.kind || fmt.Sprint(outcome.Writes) != fmt.Sprint(test.writes) {
				t.Fatalf("outcome=%+v, want %v %q %v", outcome, expected, test.kind, test.writes)
			}
			if outcome := execution.Step(3, nil); outcome.Completion != expr.CompletionUnknown {
				t.Fatal("accepted a previously visited source occurrence")
			}
		})
	}
}

func TestDataTableExecutionRequiresKnownEntryAndAuthority(t *testing.T) {
	texts := []string{"@MAIN", "#DIM USER_N", `DT_CREATE "d"`, `DT_COLUMN_OPTIONS "d","id",DEFAULT,"bad"`, "RETURN"}
	lines := make([]source.Line, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	names, options := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
	catalog := source.CompileDeclarationSnapshot(dataTableExecutionReader{lines: lines}, names)
	availability := source.CompileFunctionAvailability(catalog, options)
	plan, ok := PrepareDataTableExecution(catalog, availability, "MAIN", "MAIN.ERB:1:@MAIN", value.EngineEmueraEM, names, options)
	if !ok {
		t.Fatal("source was rejected")
	}
	execution, ok := plan.New()
	if !ok {
		t.Fatal("execution was rejected")
	}
	if outcome := execution.Step(3, nil); outcome.Completion != expr.CompletionUnknown {
		t.Fatal("accepted a table creation with unknown entry state")
	}
	if outcome := execution.Step(4, nil); outcome.Completion != expr.CompletionUnknown {
		t.Fatal("accepted column access without an established table")
	}
	if _, ok := PrepareDataTableExecution(catalog, availability, "MAIN", "MAIN.ERB:2:@MAIN", value.EngineEmueraEM, names, options); ok {
		t.Fatal("accepted a different function occurrence")
	}
}

func TestDataTableExecutionPlanIsolatesInvocations(t *testing.T) {
	texts := []string{"@MAIN", `DT_RELEASE "d"`, `DT_CREATE "d"`, `DT_COLUMN_OPTIONS "d","id",DEFAULT,"bad"`, "RETURN"}
	lines := make([]source.Line, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	names, options := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
	reader := dataTableExecutionReader{lines: lines}
	catalog := source.CompileDeclarations(reader, names)
	availability := source.CompileFunctionAvailability(catalog, options)
	plan, ok := PrepareDataTableExecution(catalog, availability, "MAIN", "MAIN.ERB:1:@MAIN", value.EngineEmueraEM, names, options)
	if !ok {
		t.Fatal("source plan was rejected")
	}
	first, ok := plan.New()
	if !ok {
		t.Fatal("first invocation was rejected")
	}
	second, ok := plan.New()
	if !ok {
		t.Fatal("second invocation was rejected")
	}
	for _, statement := range []uint64{2, 3} {
		if outcome := first.Step(statement, nil); outcome.Completion != expr.CompletionNormal {
			t.Fatalf("first invocation rejected statement %d", statement)
		}
	}
	if outcome := second.Step(3, nil); outcome.Completion != expr.CompletionUnknown {
		t.Fatal("second invocation reused the first invocation's table state")
	}
	lines[3].Text = `DT_COLUMN_OPTIONS "d","id",DEFAULT,1`
	if _, ok := plan.New(); ok {
		t.Fatal("source plan survived a live source change")
	}
	if outcome := first.Step(4, nil); outcome.Completion != expr.CompletionUnknown {
		t.Fatal("active invocation survived a live source change")
	}
}

func TestDataTableOptionsArgumentsRespectSyntaxPolicy(t *testing.T) {
	args := []string{`"d"`, `"id"`, "\u3000DEFAULT\u3000", "1"}
	allow := policy.SyntaxPolicy{Configured: true, AllowFullWidthSpace: true}
	deny := policy.SyntaxPolicy{Configured: true}
	if !DataTableOptionsArguments(args, allow) || DataTableOptionsArguments(args, deny) {
		t.Fatal("option parsing ignored the selected whitespace policy")
	}
}

func TestDataTableExecutionForkSeparatesResources(t *testing.T) {
	texts := []string{"@MAIN", `DT_RELEASE "d"`, `DT_CREATE "d"`, `DT_RELEASE "d"`, `DT_COLUMN_OPTIONS "d","id",DEFAULT,"bad"`, "RETURN"}
	lines := make([]source.Line, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	names, options := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
	catalog := source.CompileDeclarationSnapshot(dataTableExecutionReader{lines: lines}, names)
	availability := source.CompileFunctionAvailability(catalog, options)
	plan, ok := PrepareDataTableExecution(catalog, availability, "MAIN", "MAIN.ERB:1:@MAIN", value.EngineEmueraEM, names, options)
	if !ok {
		t.Fatal("source plan was rejected")
	}
	execution, _ := plan.New()
	for _, statement := range []uint64{2, 3} {
		if outcome := execution.Step(statement, nil); outcome.Completion != expr.CompletionNormal {
			t.Fatalf("statement %d was rejected", statement)
		}
	}
	left, ok := execution.Fork()
	if !ok {
		t.Fatal("left branch was rejected")
	}
	right, ok := execution.Fork()
	if !ok {
		t.Fatal("right branch was rejected")
	}
	if outcome := left.Step(4, nil); outcome.Completion != expr.CompletionNormal {
		t.Fatal("release was rejected")
	}
	if outcome := left.Step(5, nil); outcome.Completion != expr.CompletionUnknown {
		t.Fatal("released table was treated as present")
	}
	if outcome := right.Step(5, nil); outcome.Completion != expr.CompletionFailed || outcome.Failure != DTWrongType {
		t.Fatalf("right branch outcome=%+v", outcome)
	}
}
