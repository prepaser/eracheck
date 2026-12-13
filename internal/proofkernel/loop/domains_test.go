package loop

import (
	"math"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func TestExecutionSkipsUnevaluatedArms(t *testing.T) {
	full := []Interval{{math.MinInt, math.MaxInt}}
	for _, text := range []string{"0 && 1 / 0", "1 || 1 / 0"} {
		expression, ok := syntax.ParseDefault(syntax.NewArena(), text)
		if !ok || !forExecutionSupported(expression, "I", full, nil) {
			t.Fatalf("short-circuit arm evaluated: %q", text)
		}
	}
	expression, ok := syntax.ParseDefault(syntax.NewArena(), "I == -1 ? 1 / 0 # 7")
	if !ok || !forExecutionSupported(expression, "I", []Interval{{0, 3}}, nil) {
		t.Fatal("unselected arm evaluated")
	}
	if forExecutionSupported(expression, "I", []Interval{{-1, 3}}, nil) {
		t.Fatal("reachable division accepted")
	}
}

func TestExecutionGateStringDomain(t *testing.T) {
	texts := []string{"@LABEL(ARG)", "#FUNCTIONS", "SELECTCASE ARG", "CASE 1 TO 2", `RETURNF "item"`, "CASE 4", `RETURNF "other"`, "CASEELSE", `RETURNF ""`, "ENDSELECT", "@MAIN"}
	lines := make(gateSourceReader, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Text: text, Active: true}
	}
	catalog := source.CompileDeclarationSnapshot(lines, policy.DefaultNamePolicy())
	input := CompileSource("test.erb", lines)
	if input == nil || !input.AttachContext(NewContext(catalog)) {
		t.Fatal("catalog attachment failed")
	}
	expression, ok := syntax.ParseDefault(syntax.NewArena(), `LABEL(I) != ""`)
	if !ok {
		t.Fatal("predicate parse failed")
	}
	truth, falsity, ok := forExecutionBooleanDomains(expression, "I", []Interval{{math.MinInt, math.MaxInt}}, newForExecutionGateResolver(input))
	if !ok || !guardedSafeSameIntervals(truth, []Interval{{1, 2}, {4, 4}}) || !guardedSafeSameIntervals(falsity, []Interval{{math.MinInt, 0}, {3, 3}, {5, math.MaxInt}}) {
		t.Fatalf("domains = %v, %v, %t", truth, falsity, ok)
	}
}
