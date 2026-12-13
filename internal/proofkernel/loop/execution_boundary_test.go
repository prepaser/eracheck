package loop

import (
	"math"
	"testing"

	pksource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func bindSIFScope(t *testing.T, successor string, mutate func(*pksource.Line)) (Scope, bool) {
	t.Helper()
	lines := []pksource.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#DIM VALUES, 3", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "FOR I, 0, 2", Active: true},
		{ID: 4, Line: 4, EndLine: 4, Text: "SIF I >= 0", Active: true},
		{ID: 5, Line: 5, EndLine: 5, Text: successor, Active: true},
		{ID: 6, Line: 6, EndLine: 6, Text: "NEXT", Active: true},
		{ID: 7, Line: 7, EndLine: 7, Text: "@OTHER", Active: true},
	}
	if mutate != nil {
		mutate(&lines[4])
	}
	source := CompileSource("MAIN.ERB", lines)
	if source == nil {
		t.Fatal("SIF source failed to compile")
	}
	scope, ok := source.Bind(source.Digest(), 3, 4)
	return scope, ok
}

func TestForScopeAuthenticatesConditionalAndSIFPhysicalBoundaries(t *testing.T) {
	scope, bound := bindSIFScope(t, "VALUES:I = 0", nil)
	if !bound {
		t.Fatal("valid SIF scope failed to bind")
	}
	if !scope.HasConditionalControl() {
		t.Fatal("SIF was not recorded as conditional loop control")
	}
	if !scope.HasValidSIFSuccessor() {
		t.Fatal("physical SIF successor was not accepted")
	}

	for name, mutate := range map[string]func(*pksource.Line){
		"inactive":       func(line *pksource.Line) { line.Active = false },
		"ambiguous":      func(line *pksource.Line) { line.Ambiguous = true },
		"nested-control": func(line *pksource.Line) { line.Text = "IF I > 0" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate, bound := bindSIFScope(t, "VALUES:I = 0", mutate)
			if bound && candidate.HasValidSIFSuccessor() {
				t.Fatalf("invalid SIF successor accepted: %s", name)
			}
		})
	}
}

func TestForExecutionFlagRelationTracksMonotoneFirstIteration(t *testing.T) {
	resolver := &forExecutionGateResolver{firstIteration: 4}
	all := []Interval{{math.MinInt, math.MaxInt}}
	after := []Interval{{math.MinInt, 3}, {5, math.MaxInt}}
	for _, test := range []struct {
		operator, negation string
		constant           int
		truth              []Interval
		false              []Interval
	}{
		{operator: "==", negation: "!=", constant: 0, truth: all, false: after},
		{operator: "==", negation: "!=", constant: 1, truth: after, false: all},
		{operator: "!=", negation: "==", constant: 0, truth: after, false: all},
		{operator: "<", negation: ">=", constant: 1, truth: all, false: after},
	} {
		truth, ok := forExecutionFlagRelationIntervals(test.operator, test.constant, resolver)
		if !ok || !equalForIntervals(truth, test.truth) {
			t.Errorf("%s %d truth = %v/%t, want %v", test.operator, test.constant, truth, ok, test.truth)
		}
		inverse, ok := forExecutionFlagRelationIntervals(test.negation, test.constant, resolver)
		if !ok || !equalForIntervals(inverse, test.false) {
			t.Errorf("%s %d inverse = %v/%t, want %v", test.operator, test.constant, inverse, ok, test.false)
		}
	}
}

func TestGuardedSafeMethodCallRequiresSourceBackedPureContract(t *testing.T) {
	if !guardedSafeMethodCall("ABS", 1) {
		t.Fatal("modeled pure method was not accepted")
	}
	for _, test := range []struct {
		name  string
		arity int
	}{
		{name: "ABS", arity: 0},
		{name: "ABS", arity: 2},
		{name: "UNKNOWN_METHOD", arity: 1},
		{name: "SETVAR", arity: 2},
	} {
		if guardedSafeMethodCall(test.name, test.arity) {
			t.Fatalf("unsafe method contract accepted: %s/%d", test.name, test.arity)
		}
	}
}
