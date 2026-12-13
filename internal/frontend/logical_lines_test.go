package frontend

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestLogicalLines(t *testing.T) {
	lines, candidates := LogicalLines("test.erb", "A\r\n{\r\n B\r\n C\n}\nD")
	if len(candidates) != 0 || len(lines) != 3 {
		t.Fatalf("lines = %#v, candidates = %#v", lines, candidates)
	}
	if lines[1].Text != "B  C" || lines[1].Line != 2 || lines[1].EndLine != 5 {
		t.Fatalf("continuation = %#v", lines[1])
	}
}

func TestLogicalLinesRecovery(t *testing.T) {
	lines, candidates := LogicalLines("test.erb", "}\n{\nA")
	if len(lines) != 1 || len(candidates) != 2 {
		t.Fatalf("lines = %#v, candidates = %#v", lines, candidates)
	}
	if candidates[0].Code != "ERA159" || candidates[1].Code != "ERA159" {
		t.Fatalf("candidates = %#v", candidates)
	}
}

func TestLogicalLinesUnclosedContinuationEndsAtEOF(t *testing.T) {
	for _, test := range []struct {
		source string
		want   uint32
	}{
		{"{", 1},
		{"{\nA", 2},
	} {
		lines, candidates := LogicalLines("test.erb", test.source)
		if len(candidates) != 1 || candidates[0].Code != "ERA159" || len(lines) != 1 || lines[0].EndLine != test.want {
			t.Fatalf("source %q: lines=%#v candidates=%#v", test.source, lines, candidates)
		}
	}
}

func TestLogicalLinesRejectsTrailingContinuationTerminatorText(t *testing.T) {
	lines, candidates := LogicalLines("test.erb", "{\nA\n} trailing\n}")
	if len(lines) != 1 || len(candidates) != 1 {
		t.Fatalf("lines=%#v candidates=%#v", lines, candidates)
	}
	if candidates[0].Code != "ERA159" || candidates[0].At.Line != 3 {
		t.Fatalf("candidates=%#v", candidates)
	}
}

func TestLogicalLinesKeepsInnerStarterWithTrailingText(t *testing.T) {
	lines, candidates := LogicalLines("test.erb", "{\nA\n{ \nB\n}\n")
	if len(candidates) != 0 || len(lines) != 1 || lines[0].Text != "A {  B" {
		t.Fatalf("lines=%#v candidates=%#v", lines, candidates)
	}
}

func TestLogicalLinesReplacement(t *testing.T) {
	lines, candidates := LogicalLinesWithReplacement("test.erb", "{\nA\nB\n}\n", "|")
	if len(candidates) != 0 || len(lines) < 1 || lines[0].Text != "A|B|" {
		t.Fatalf("replacement = %#v, candidates = %#v", lines, candidates)
	}
}

func TestLogicalLinesUseRuntimeWhitespaceForMarkers(t *testing.T) {
	lines, candidates := LogicalLines("test.erb", "{\u00a0\nA\n\u00a0}\u00a0\n")
	if len(candidates) != 0 || len(lines) != 1 || lines[0].Text != "A" {
		t.Fatalf("lines = %#v, candidates = %#v", lines, candidates)
	}
}

func TestLogicalLinesUsesConfiguredWhitespaceForOpeningMarker(t *testing.T) {
	policy := model.SyntaxPolicy{AllowFullWidthSpace: false}
	lines, candidates := LogicalLinesWithReplacementPolicy("test.erb", "\u00a0{\nA\nD\n", " ", policy)
	if len(candidates) != 0 || len(lines) != 3 || lines[0].Text != "\u00a0{" {
		t.Fatalf("NBSP opener = %#v, candidates = %#v", lines, candidates)
	}
	lines, candidates = LogicalLinesWithReplacementPolicy("test.erb", "\u3000{\nA\nD\n", " ", policy)
	if len(candidates) != 0 || len(lines) != 3 || lines[0].Text != "\u3000{" {
		t.Fatalf("disabled full-width opener = %#v, candidates = %#v", lines, candidates)
	}
	lines, candidates = LogicalLinesWithReplacementPolicy("test.erb", "{\u3000\nA\n}\n", " ", policy)
	if len(candidates) != 0 || len(lines) != 1 || lines[0].Text != "A" {
		t.Fatalf("trailing full-width opener = %#v, candidates = %#v", lines, candidates)
	}
}
