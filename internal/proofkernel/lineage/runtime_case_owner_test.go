package lineage

import (
	"sync"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestCaseOwnerIndex(t *testing.T) {
	for _, test := range []struct {
		name   string
		lines  []string
		syntax SyntaxPolicy
		want   map[int]int
	}{
		{
			name:  "nested selects",
			lines: []string{"SELECTCASE 1", "CASE 0", "SELECTCASE 2", "CASE 1", "ENDSELECT", "CASE IS / X", "ENDSELECT", "CASE 9"},
			want:  map[int]int{1: 0, 3: 2, 5: 0, 7: -1},
		},
		{
			name:  "unmatched ends and open selects",
			lines: []string{"ENDSELECT", "CASE 0", "SELECTCASE 1", "SELECTCASE 2", "ENDSELECT", "CASE 1", "ENDSELECT", "ENDSELECT", "CASE 2", "SELECTCASE 3", "CASE 3"},
			want:  map[int]int{1: -1, 5: 2, 8: -1, 10: 9},
		},
		{
			name:  "default command policy",
			lines: []string{"selectcase\u30001", "case 0", "endselect", "CASE 1"},
			want:  map[int]int{1: 0, 3: -1},
		},
		{
			name:   "strict command policy",
			lines:  []string{"selectcase 1", "CASE 0", "SELECTCASE\u30001", "CASE 1", "SELECTCASE 2", "case 2", "CASE 3"},
			syntax: SyntaxPolicy{Configured: true, CommandCaseSensitive: true},
			want:   map[int]int{1: -1, 3: -1, 6: 4},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes := make([]Node, len(test.lines))
			for i, line := range test.lines {
				nodes[i].Source = line
			}
			view := newSourceFunctionView(engine.SummaryFunction{SyntaxPolicy: test.syntax, CFG: CFGCertificate{Nodes: nodes}})
			for at, want := range test.want {
				if got := view.caseOwner(at); got != want {
					t.Errorf("case at %d: owner = %d, want %d", at, got, want)
				}
			}
		})
	}
}

func TestCaseOwnerIndexConcurrent(t *testing.T) {
	view := newSourceFunctionView(engine.SummaryFunction{CFG: CFGCertificate{Nodes: []Node{
		{Source: "SELECTCASE 1"}, {Source: "CASE 1"}, {Source: "SELECTCASE 2"}, {Source: "CASE 2"},
	}}})
	var workers sync.WaitGroup
	for range 32 {
		workers.Go(func() {
			if got := view.caseOwner(3); got != 2 {
				t.Errorf("nested owner = %d, want 2", got)
			}
		})
	}
	workers.Wait()
}
