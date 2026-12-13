package loop

import (
	"fmt"
	"math"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	pksource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestForExecutionBindsAccessAndCompleteBody(t *testing.T) {
	constant := func(n int) expr.ExprCertificate {
		if n < 0 {
			return expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprInteger, Value: value.Constant(-n), Provenance: expr.LiteralProvenance}, {Kind: expr.ExprUnary, Symbol: "-", Left: 1}}, Root: 2}
		}
		return expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprInteger, Value: value.Constant(n), Provenance: expr.LiteralProvenance}}, Root: 1}
	}
	index := expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprFact, Symbol: "I", Value: value.Interval(-1, 3), Provenance: expr.MutableFactProvenance, Auth: "loop", Present: true}}, Root: 1,
		Facts: executionFactMap{"I": {Value: value.Interval(-1, 3), Auth: "loop"}}}
	declaration := "#DIMS NAMES, 3"
	source := `PRINTS I < 0 ? "" # NAMES:I`
	witness := RangeWitness{Header: "FOR I, -1, 4", Next: "NEXT", IndexSource: "I", Counter: "I",
		Start: constant(-1), End: constant(4), Step: constant(1), Body: []string{source},
		Array:     pksource.ArrayDeclarationWitness{Source: declaration, File: "MAIN.ERB", Line: 2, Name: "NAMES", Size: 3, Dimension: 1, String: true, Digest: sourceDigest(declaration)},
		Execution: &ExecutionWitness{BodyIndex: 0, Statement: source, Min: 0, Max: 3}}
	if ok, failure := certifiesForIndexOutOfBoundsWithFailure(index, witness); !ok {
		t.Fatalf("executed bad index rejected: %+v", failure)
	}
	for _, mutate := range []func(*RangeWitness){
		func(w *RangeWitness) { w.Execution.BodyIndex = -1 },
		func(w *RangeWitness) { w.Execution.Statement = "PRINTS NAMES:I" },
		func(w *RangeWitness) { w.Execution.AccessOrdinal = 1 },
		func(w *RangeWitness) { w.Execution.Min = -1 },
		func(w *RangeWitness) { w.Execution.Max = 2 },
		func(w *RangeWitness) { w.Body = append(w.Body, "BREAK") },
		func(w *RangeWitness) { w.Body = append(w.Body, "I += 1") },
		func(w *RangeWitness) { w.Body = append(w.Body, "CALL UNKNOWN") },
	} {
		changed := witness
		x := *witness.Execution
		changed.Execution = &x
		changed.Body = append([]string(nil), witness.Body...)
		mutate(&changed)
		if ok, _ := certifiesForIndexOutOfBoundsWithFailure(index, changed); ok {
			t.Fatalf("mutated execution accepted: %+v", changed)
		}
	}
	source = `PRINTS I >= 0 && I < 3 ? NAMES:I # NAMES:I`
	witness.Body = []string{source}
	witness.Execution.Statement = source
	witness.Execution.Min, witness.Execution.Max = -1, 3
	if ok, _ := certifiesForIndexOutOfBoundsWithFailure(index, witness); ok {
		t.Fatal("safe first occurrence borrowed unsafe sibling")
	}
	witness.Execution.AccessOrdinal = 1
	if ok, _ := certifiesForIndexOutOfBoundsWithFailure(index, witness); !ok {
		t.Fatal("unsafe second occurrence was not certified")
	}
}

func TestForExecutionCertifiesCounterGuardedStatementsAndExits(t *testing.T) {
	index := expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {
		Kind: expr.ExprFact, Symbol: "I", Value: value.Interval(-1, 3), Provenance: expr.MutableFactProvenance, Auth: "loop", Present: true,
	}}, Root: 1, Facts: executionFactMap{"I": {Value: value.Interval(-1, 3), Auth: "loop"}}}
	declaration := "#DIM VALUES, 3"
	array := pksource.ArrayDeclarationWitness{Source: declaration, File: "MAIN.ERB", Line: 1, Name: "VALUES", Size: 3, Dimension: 1, Digest: sourceDigest(declaration)}
	for _, test := range []struct {
		name, access string
		body         []string
		want         bool
		gap          bool
	}{
		{name: "if out of bounds", body: []string{"IF I < 0", "VALUES:I = 0", "ELSE", "PRINTL safe", "ENDIF"}, access: "VALUES:I = 0", want: true},
		{name: "if excludes invalid values", body: []string{"IF I >= 0 && I < 3", "VALUES:I = 0", "ENDIF"}, access: "VALUES:I = 0", want: false},
		{name: "elseif out of bounds", body: []string{"IF I < 0", "PRINTL negative", "ELSEIF I >= 3", "VALUES:I = 0", "ELSE", "PRINTL safe", "ENDIF"}, access: "VALUES:I = 0", want: true},
		{name: "sif continue skips negative", body: []string{"SIF I < 0", "CONTINUE", "VALUES:I = 0"}, access: "VALUES:I = 0", want: true},
		{name: "sif physical gap remains unknown", body: []string{"SIF I < 0", "CONTINUE", "VALUES:I = 0"}, access: "VALUES:I = 0", gap: true},
		{name: "break before access", body: []string{"IF I < 0", "BREAK", "ENDIF", "VALUES:I = 0"}, access: "VALUES:I = 0", want: false},
		{name: "break after access", body: []string{"VALUES:I = 0", "IF I >= 2", "BREAK", "ENDIF"}, access: "VALUES:I = 0", want: true},
		{name: "return prevents later access", body: []string{"IF I < 0", "RETURN", "ENDIF", "VALUES:I = 0"}, access: "VALUES:I = 0", want: false},
		{name: "return after access", body: []string{"VALUES:I = 0", "IF I >= 2", "RETURN", "ENDIF"}, access: "VALUES:I = 0", want: true},
		{name: "sif expression access", body: []string{"SIF VALUES:I"}, access: "SIF VALUES:I", want: true},
		{name: "unknown call remains unknown", body: []string{"IF I < 0", "VALUES:I = 0", "ENDIF", "CALL CHANGE"}, access: "VALUES:I = 0", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			lines := []pksource.Line{{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true}, {ID: 2, Line: 2, EndLine: 2, Text: "FOR I, -1, 4", Active: true}}
			var accessID uint64
			for i, line := range test.body {
				id := uint64(i + 3)
				lineNumber := uint32(i + 3)
				if test.gap && i > 0 {
					lineNumber++
				}
				lines = append(lines, pksource.Line{ID: id, Line: lineNumber, EndLine: lineNumber, Text: line, Active: true})
				if line == test.access {
					accessID = id
				}
			}
			lines = append(lines, pksource.Line{ID: uint64(len(lines) + 1), Line: uint32(len(lines) + 1), EndLine: uint32(len(lines) + 1), Text: "NEXT", Active: true})
			source := CompileSource("MAIN.ERB", lines)
			scope, ok := source.Bind(source.Digest(), 2, accessID)
			if !ok {
				t.Fatal("loop scope not bound")
			}
			statement := test.access
			claim := RangeWitness{
				IndexSource: "I", Counter: "I", Start: constantCertificate(-1), End: constantCertificate(4), Step: constantCertificate(1), Array: array,
				Execution: &ExecutionWitness{Statement: statement, AccessOrdinal: 0},
			}
			if minimum, maximum, valid := scope.ExecutedIndexBounds(index, claim); valid {
				claim.Execution.Min, claim.Execution.Max = minimum, maximum
			} else if test.want {
				t.Fatal("source-derived execution bounds unavailable")
			}
			got, failure := scope.CertifiesIndexOutOfBounds(index, claim)
			if got != test.want {
				t.Fatalf("got %t want %t, failure=%+v", got, test.want, failure)
			}
		})
	}
}

func TestForExecutionMonotoneFlagExcludesFirstIteration(t *testing.T) {
	texts := []string{
		"@MAIN", "#DIM VALUES, 4", "#DIM FLAG", "FLAG = 0", "FOR I, 0, 4",
		"IF !FLAG", "VALUES:I = 0", "ELSE", "VALUES:(I - 1) = 0", "ENDIF", "FLAG = 1", "NEXT",
	}
	lines := make([]pksource.Line, len(texts))
	var headerID, accessID uint64
	for index, text := range texts {
		id, line := uint64(index+1), uint32(index+1)
		lines[index] = pksource.Line{ID: id, Line: line, EndLine: line, Text: text, Active: true}
		if text == "FOR I, 0, 4" {
			headerID = id
		}
		if text == "VALUES:(I - 1) = 0" {
			accessID = id
		}
	}
	source := CompileSource("MAIN.ERB", lines)
	scope, ok := source.Bind(source.Digest(), headerID, accessID)
	if !ok {
		t.Fatal("loop scope did not bind")
	}
	index := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{},
			{Kind: expr.ExprFact, Symbol: "I", Value: value.Interval(0, 3), Provenance: expr.MutableFactProvenance, Auth: "loop", Present: true},
			{Kind: expr.ExprInteger, Value: value.Constant(1), Provenance: expr.LiteralProvenance},
			{Kind: expr.ExprBinary, Symbol: "-", Left: 1, Right: 2},
		},
		Root: 3, Facts: executionFactMap{"I": {Value: value.Interval(0, 3), Auth: "loop"}}, Source: "I - 1",
	}
	claim := RangeWitness{
		IndexSource: "I - 1", Counter: "I", Start: constantCertificate(0), End: constantCertificate(4), Step: constantCertificate(1),
		Array:     pksource.ArrayDeclarationWitness{Source: "#DIM VALUES, 4", File: "MAIN.ERB", Line: 2, Name: "VALUES", Size: 4, Dimension: 1, Digest: sourceDigest("#DIM VALUES, 4")},
		Execution: &ExecutionWitness{Statement: "VALUES:(I - 1) = 0", AccessOrdinal: 0},
	}
	minimum, maximum, valid := scope.ExecutedIndexBounds(index, claim)
	if !valid || minimum != 0 || maximum != 2 {
		t.Fatalf("monotone flag did not narrow later-iteration index: %d..%d/%v", minimum, maximum, valid)
	}
	claim.Execution.Min, claim.Execution.Max = minimum, maximum
	if certified, failure := scope.CertifiesIndexOutOfBounds(index, claim); certified {
		t.Fatalf("safe later-iteration access was reported out of bounds: %+v", failure)
	}
}

func constantCertificate(n int) expr.ExprCertificate {
	if n < 0 {
		return expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprInteger, Value: value.Constant(-n), Provenance: expr.LiteralProvenance}, {Kind: expr.ExprUnary, Symbol: "-", Left: 1}}, Root: 2}
	}
	return expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprInteger, Value: value.Constant(n), Provenance: expr.LiteralProvenance}}, Root: 1}
}

func TestForSourceRejectsContextualAndNestedLoops(t *testing.T) {
	for _, lines := range [][]pksource.Line{
		{
			{ID: 1, Text: "@MAIN", Active: true}, {ID: 2, Text: "IF FLAG", Active: true},
			{ID: 3, Text: "FOR I, 0, 4", Active: true}, {ID: 4, Text: "VALUES:I = 0", Active: true},
			{ID: 5, Text: "NEXT", Active: true}, {ID: 6, Text: "ENDIF", Active: true},
		},
		{
			{ID: 1, Text: "@MAIN", Active: true}, {ID: 2, Text: "FOR I, 0, 4", Active: true},
			{ID: 3, Text: "FOR J, 0, 4", Active: true}, {ID: 4, Text: "VALUES:J = 0", Active: true},
			{ID: 5, Text: "NEXT", Active: true}, {ID: 6, Text: "NEXT", Active: true},
		},
	} {
		source := CompileSource("MAIN.ERB", lines)
		if source == nil {
			t.Fatal("source compilation failed")
		}
		if _, ok := source.Bind(source.Digest(), 3, 4); ok {
			t.Fatal("contextual or nested loop scope was accepted")
		}
	}
}

func TestForExecutionGuardAndExitIntervalsConcrete(t *testing.T) {
	steps := []int{-2, -1, 1, 2}
	operators := []string{"<", "<=", ">", ">=", "==", "!="}
	contains := func(intervals []Interval, value int) bool {
		for _, interval := range intervals {
			if value >= interval.Lo && value <= interval.Hi {
				return true
			}
		}
		return false
	}
	for start := -3; start <= 3; start++ {
		for _, step := range steps {
			for count := 1; count <= 4; count++ {
				end := start + count*step
				low, high, ok := sourceForBounds(start, end, step)
				if !ok {
					t.Fatalf("invalid concrete range %d..%d step %d", start, end, step)
				}
				var sequence []int
				for value := start; step > 0 && value < end || step < 0 && value > end; value += step {
					sequence = append(sequence, value)
				}
				for _, operator := range operators {
					for threshold := -3; threshold <= 3; threshold++ {
						source := fmt.Sprintf("I %s %d", operator, threshold)
						arena := &syntax.Arena{}
						expression, parsed := parseExpressionIn(arena, source)
						if !parsed {
							t.Fatalf("condition parse failed: %s", source)
						}
						for _, truth := range []bool{false, true} {
							intervals, valid := forGuardIntervals(expression, "I", truth)
							if !valid {
								t.Fatalf("condition rejected: %s truth=%t", source, truth)
							}
							wantFirst, hasFirst := 0, false
							for _, value := range sequence {
								selected := valueMatchesForGuard(value, operator, threshold)
								if selected != truth {
									continue
								}
								if !hasFirst {
									wantFirst, hasFirst = value, true
								}
							}
							gotFirst, hasGot := FirstValue(intervals, low, high, step)
							if hasGot != hasFirst || hasGot && gotFirst != wantFirst {
								t.Fatalf("first value %s truth=%t range=%v step=%d: got %d/%t want %d/%t", source, truth, sequence, step, gotFirst, hasGot, wantFirst, hasFirst)
							}
							continueAllowed := SubtractIntervals([]Interval{{math.MinInt, math.MaxInt}}, intervals)
							breakAllowed := []Interval{{math.MinInt, math.MaxInt}}
							if hasFirst {
								if step > 0 {
									before, _ := sourceCheckedSub(wantFirst, 1)
									through := Interval{low, before}
									breakAllowed = IntersectIntervals(breakAllowed, []Interval{through})
								} else {
									after, _ := sourceCheckedAdd(wantFirst, 1)
									breakAllowed = IntersectIntervals(breakAllowed, []Interval{{after, high}})
								}
							}
							returnAllowed := []Interval{{math.MinInt, math.MaxInt}}
							if hasFirst {
								if step > 0 {
									returnAllowed = IntersectIntervals(returnAllowed, []Interval{{low, wantFirst}})
								} else {
									returnAllowed = IntersectIntervals(returnAllowed, []Interval{{wantFirst, high}})
								}
							}
							for index, value := range sequence {
								exit := valueMatchesForGuard(value, operator, threshold) == truth
								if contains(continueAllowed, value) == exit {
									t.Fatalf("CONTINUE mask mismatch: %s truth=%t value=%d", source, truth, value)
								}
								wantBefore, wantThrough := !hasFirst || index < firstSequenceIndex(sequence, wantFirst), !hasFirst || index <= firstSequenceIndex(sequence, wantFirst)
								if contains(breakAllowed, value) != wantBefore || contains(returnAllowed, value) != wantThrough {
									t.Fatalf("exit mask mismatch: %s truth=%t value=%d", source, truth, value)
								}
							}
						}
					}
				}
			}
		}
	}
}

func valueMatchesForGuard(value int, operator string, threshold int) bool {
	switch operator {
	case "<":
		return value < threshold
	case "<=":
		return value <= threshold
	case ">":
		return value > threshold
	case ">=":
		return value >= threshold
	case "==":
		return value == threshold
	case "!=":
		return value != threshold
	}
	return false
}

func firstSequenceIndex(values []int, target int) int {
	for index, value := range values {
		if value == target {
			return index
		}
	}
	return len(values)
}

func TestForGuardIntervalsConcrete(t *testing.T) {
	for _, op := range []string{"<", "<=", ">", ">=", "==", "!="} {
		for constant := -3; constant <= 3; constant++ {
			for _, truth := range []bool{false, true} {
				source := fmt.Sprintf("I %s %d", op, constant)
				if !withExpression(source, func(expr syntax.Ref) bool {
					spans, ok := forGuardIntervals(expr, "I", truth)
					if !ok {
						t.Fatalf("guard rejected: %s", source)
					}
					for i := -5; i <= 5; i++ {
						var expected bool
						switch op {
						case "<":
							expected = i < constant
						case "<=":
							expected = i <= constant
						case ">":
							expected = i > constant
						case ">=":
							expected = i >= constant
						case "==":
							expected = i == constant
						case "!=":
							expected = i != constant
						}
						found := false
						for _, span := range spans {
							found = found || i >= span.Lo && i <= span.Hi
						}
						if found != (expected == truth) {
							t.Fatalf("%s truth=%t value=%d spans=%v", source, truth, i, spans)
						}
					}
					return true
				}) {
					t.Fatalf("could not parse %q", source)
				}
			}
		}
	}
}

type executionFactMap map[string]expr.Fact

func (facts executionFactMap) Lookup(name string) (expr.Fact, bool) {
	fact, ok := facts[name]
	return fact, ok
}
