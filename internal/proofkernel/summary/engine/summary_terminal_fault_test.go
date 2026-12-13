package engine

import (
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestTerminalArrayFaultRequiresCertainLocalIndex(t *testing.T) {
	for _, tc := range []struct {
		name, declaration, assignment, ret string
		want                               bool
	}{
		{"out of range", "#DIM USER_A,3", "USER_I=99", "RETURNF USER_A:USER_I", true},
		{"negative", "#DIM USER_A,3", "USER_I=-1", "RETURNF USER_A:USER_I", true},
		{"computed selector", "#DIM USER_A,3", "USER_I=99", "RETURNF USER_A:(USER_I+0)", true},
		{"computed zero divisor", "#DIM USER_A,3", "USER_I=99", "RETURNF 1/(USER_I-99)", true},
		{"computed zero remainder", "#DIM USER_A,3", "USER_I=99", "RETURNF 1%(USER_I-99)", true},
		{"global zero divisor", "#DIM USER_A,3", "USER_I=99", "RETURNF 1/(USER_G-1)", true},
		{"fault before return", "#DIM USER_A,3", "USER_I=1/(USER_G-1)", "RETURNF 1", true},
		{"short circuit", "#DIM USER_A,3", "USER_I=99", "RETURNF 0 && (1/(USER_I-99))", false},
		{"nonzero divisor", "#DIM USER_A,3", "USER_I=99", "RETURNF 1/(USER_I-98)", false},
		{"in range", "#DIM USER_A,3", "USER_I=1", "RETURNF USER_A:USER_I", false},
		{"reference", "#DIM REF USER_A,3", "USER_I=99", "RETURNF USER_A:USER_I", false},
		{"multi dimension", "#DIM USER_A,3,2", "USER_I=99", "RETURNF USER_A:USER_I", false},
		{"unknown index", "#DIM USER_A,3", "USER_I=RAND:2", "RETURNF USER_A:USER_I", false},
		{"unknown call", "#DIM USER_A,3", "CALL USER_UNKNOWN", "RETURNF USER_A:USER_I", false},
		{"indexed expression", "#DIM USER_A,3", "USER_I=99", "RETURNF 1+USER_A:USER_I", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			texts := []string{"@USER_F()", "#FUNCTION", tc.declaration, "#DIM USER_I", "USER_G=1", tc.assignment, tc.ret}
			lines := make([]proofsource.Line, len(texts))
			for i, text := range texts {
				lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
			}
			global := proofsource.Line{ID: 100, Line: 1, EndLine: 1, Text: "#DIM USER_G", Active: true}
			reader := cfgAuthorityReader{paths: []string{"MAIN.ERB", "VARS.ERH"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines, "VARS.ERH": {global}}}
			context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
			defer context.Release()
			function := testSummaryFunction("MAIN.ERB", lines, "USER_F")
			function.Context, function.RequireSourceDeclarations, function.ReturnDirective = context, true, "#FUNCTION"
			function.CFG.Nodes = []graph.Node{{Source: "USER_G=1"}, {Source: tc.assignment}, {Source: tc.ret}}
			if got := terminalOutcome(function, nil, nil).Completion == expr.CompletionFailed; got != tc.want {
				t.Fatalf("terminal fault = %v, want %v", got, tc.want)
			}
			if tc.want {
				function.SourceLines[len(function.SourceLines)-1].Source = "RETURNF USER_A:1"
				if terminalOutcome(function, nil, nil).Completion == expr.CompletionFailed {
					t.Fatal("mutated source was accepted")
				}
			}
		})
	}
}
