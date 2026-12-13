package engine

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestSourceNonReturningFormattedOperands(t *testing.T) {
	policy, syntax := defaultNamePolicy(), defaultSyntaxPolicy()
	for _, test := range []struct {
		source string
		want   bool
	}{
		{`RETURNFORM {STOP()}`, true},
		{`RETURNFORM {1 && STOP()}`, true},
		{`RETURNFORM {0 && STOP()}`, false},
		{`RETURNFORM {UNKNOWN()}`, false},
		{`RETURNFORM \@FLAG?{STOP()}#literal\@`, false},
	} {
		node := graph.AuthenticateNodeWithSyntax(graph.Node{Source: test.source}, policy, syntax, value.EngineCommon)
		if got := sourceNonReturning(node, map[string]bool{"STOP": true}); got != test.want {
			t.Errorf("%s: non-return = %v, want %v", test.source, got, test.want)
		}
	}
}

func TestSourceNonReturningDataFormChoices(t *testing.T) {
	for _, test := range []struct {
		name   string
		source []string
		index  int
		want   bool
	}{
		{
			name:   "single entry",
			source: []string{"SKIPDISP 0", "PRINTDATA CHOICE", "DATAFORM {STOP()}", "ENDDATA"},
			index:  2,
			want:   true,
		},
		{
			name:   "single list is sequential",
			source: []string{"SKIPDISP 0", "PRINTDATAD CHOICE", "DATALIST", "DATAFORM {STOP()}", "DATAFORM text", "ENDLIST", "ENDDATA"},
			index:  3,
			want:   true,
		},
		{
			name:   "multiple lists are alternatives",
			source: []string{"STRDATA TEXT", "DATALIST", "DATAFORM {STOP()}", "ENDLIST", "DATALIST", "DATAFORM text", "ENDLIST", "ENDDATA"},
			index:  2,
			want:   false,
		},
		{
			name:   "ungrouped data are alternatives",
			source: []string{"SKIPDISP 0", "PRINTDATA CHOICE", "DATAFORM {STOP()}", "DATA text", "ENDDATA"},
			index:  2,
			want:   false,
		},
		{
			name:   "strdata does not skip",
			source: []string{"STRDATA TEXT", "DATAFORM {STOP()}", "ENDDATA"},
			index:  1,
			want:   true,
		},
		{
			name:   "plain formatted output",
			source: []string{"SKIPDISP 0", "PRINTPLAINFORM {STOP()}"},
			index:  1,
			want:   true,
		},
		{
			name:   "plain formatted output skipped",
			source: []string{"SKIPDISP 1", "PRINTPLAINFORM {STOP()}"},
			index:  1,
			want:   false,
		},
		{
			name:   "single formatted output",
			source: []string{"SKIPDISP 0", "PRINTSINGLEFORM {STOP()}"},
			index:  1,
			want:   true,
		},
		{
			name:   "unguarded printform",
			source: []string{"PRINTFORM {STOP()}"},
			index:  0,
			want:   false,
		},
		{
			name:   "skip display on",
			source: []string{"SKIPDISP 1", "PRINTFORM {STOP()}"},
			index:  1,
			want:   false,
		},
		{
			name:   "conditional guard",
			source: []string{"SIF FLAG", "SKIPDISP 0", "PRINTFORM {STOP()}"},
			index:  2,
			want:   false,
		},
		{
			name:   "paired noskip",
			source: []string{"NOSKIP", "PRINTFORM {STOP()}", "ENDNOSKIP"},
			index:  1,
			want:   true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes := make([]graph.Node, len(test.source))
			for index, source := range test.source {
				nodes[index] = graph.Node{Source: source}
			}
			compiled := Compile(graph.CFGCertificate{
				Nodes: nodes, NonReturningTargets: map[string]bool{"STOP": true},
			})
			if compiled.IsNonReturning(test.index) != test.want {
				t.Fatalf("non-return = %v, want %v", compiled.IsNonReturning(test.index), test.want)
			}
		})
	}
}

func TestSummaryNonReturningDataFormChoiceGuard(t *testing.T) {
	for _, test := range []struct {
		name   string
		source []string
		index  int
		want   bool
	}{
		{
			name:   "single entry",
			source: []string{"SKIPDISP 0", "PRINTDATA CHOICE", "DATAFORM {STOP()}", "ENDDATA"},
			index:  2,
			want:   true,
		},
		{
			name:   "mixed choices",
			source: []string{"SKIPDISP 0", "PRINTDATA CHOICE", "DATALIST", "DATAFORM {STOP()}", "ENDLIST", "DATA text", "ENDDATA"},
			index:  3,
			want:   false,
		},
		{
			name:   "unguarded printform",
			source: []string{"PRINTFORM {STOP()}"},
			index:  0,
			want:   false,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes := make([]graph.Node, len(test.source))
			for index, source := range test.source {
				nodes[index] = graph.Node{Source: source}
			}
			function := SummaryFunction{
				Name: "F", NamePolicy: defaultNamePolicy(), SyntaxPolicy: defaultSyntaxPolicy(), Profile: value.EngineCommon,
				CFG: graph.CFGCertificate{Nodes: nodes},
			}
			states := map[string]summaryState{"STOP": {mayReturn: false}}
			program := compileSummaryProgram(function, states, newSummaryExpressionCache())
			nonReturning := make([]bool, len(nodes))
			setSummaryNonReturning(function, program.calls, states, nonReturning, program)
			if nonReturning[test.index] != test.want {
				t.Fatalf("summary non-return = %v, want %v; calls=%#v", nonReturning[test.index], test.want, program.calls)
			}
		})
	}
}
