package cfg_test

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestSourceBoundLoopMatchesSummaryTopology(t *testing.T) {
	cases := []struct {
		name   string
		source []string
	}{
		{"plain", []string{"FOR I,0,5", "PRINTV I", "NEXT", "RETURN"}},
		{"external jump", []string{"GOTO INNER", "FOR I,0,5", "$INNER", "PRINTV I", "NEXT", "RETURN"}},
		{"internal jump", []string{"FOR I,0,5", "GOTO INNER", "$INNER", "PRINTV I", "NEXT", "RETURN"}},
		{"constant condition", []string{"IF 0", "GOTO INNER", "ENDIF", "FOR I,0,5", "$INNER", "NEXT"}},
		{"unknown condition", []string{"IF FLAG", "GOTO INNER", "ENDIF", "FOR I,0,5", "$INNER", "NEXT"}},
		{"selected case", []string{"SELECTCASE 2", "CASE 1 TO 3", "GOTO INNER", "ENDSELECT", "FOR I,0,5", "$INNER", "NEXT"}},
		{"empty case", []string{"SELECTCASE X", "CASE 3 TO 1", "GOTO INNER", "ENDSELECT", "FOR I,0,5", "$INNER", "NEXT"}},
		{"optional jump", []string{"TRYCGOTO INNER", "FOR I,0,5", "$INNER", "NEXT", "RETURN"}},
		{"nested loops", []string{"FOR I,0,5", "FOR J,0,5", "PRINTV J", "NEXT", "NEXT"}},
		{"conditional directives", []string{"[IF FLAG]", "GOTO INNER", "[ENDIF]", "FOR I,0,5", "$INNER", "NEXT"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for header := -1; header <= len(tc.source); header++ {
				for next := -1; next <= len(tc.source); next++ {
					for use := -1; use <= len(tc.source); use++ {
						var body []string
						if header >= 0 && next <= len(tc.source) && header < next {
							body = append(body, tc.source[header+1:next]...)
						}
						want := referenceSourceBoundLoop(tc.source, header, next, use, body)
						if got := cfg.SourceBoundLoop(tc.source, header, next, use, body); got != want {
							t.Fatalf("header=%d next=%d use=%d: got %v, want %v", header, next, use, got, want)
						}
					}
				}
			}
		})
	}
	if cfg.SourceBoundLoop([]string{"FOR I,0,5", "PRINTV I", "NEXT"}, 0, 2, 1, []string{"PRINTV J"}) {
		t.Fatal("accepted mismatched loop body")
	}
}

func referenceSourceBoundLoop(source []string, header, next, use int, body []string) bool {
	if header < 0 || header >= len(source) || next < 0 || next >= len(source) || use <= header || use > next || len(body) != next-header-1 {
		return false
	}
	nodes := make([]graph.Node, len(source))
	for index, text := range source {
		if index > header && index < next && body[index-header-1] != text {
			return false
		}
		nodes[index].Source = text
	}
	offsets, targets, _ := engine.Compile(graph.CFGCertificate{Nodes: nodes}).CSR()
	for from := range source {
		if from >= header && from <= next {
			continue
		}
		for _, to := range targets[offsets[from]:offsets[from+1]] {
			if int(to) > header && int(to) <= next {
				return false
			}
		}
	}
	return true
}
