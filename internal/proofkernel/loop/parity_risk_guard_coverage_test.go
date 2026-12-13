package loop

import (
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
	"math"
	"testing"
)

func riskGuardExpression(t *testing.T, source string) syntax.Ref {
	t.Helper()
	arena := &syntax.Arena{}
	expression, ok := parseExpressionIn(arena, source)
	if !ok {
		t.Fatalf("expression %q did not parse", source)
	}
	return expression
}

func riskGuardContains(intervals []Interval, value int) bool {
	for _, interval := range intervals {
		if interval.Lo <= value && value <= interval.Hi {
			return true
		}
	}
	return false
}

func TestRiskGuardExecutionBooleanDomainsPreserveShortCircuitAndConditionalPaths(t *testing.T) {
	resolver := newForExecutionGateResolver(nil)
	domain := []Interval{{-2, 2}}
	for _, test := range []struct {
		source              string
		wantTrue, wantFalse []int
	}{
		{source: "I == 0", wantTrue: []int{0}, wantFalse: []int{-2, -1, 1, 2}},
		{source: "I == 0 && I != 1", wantTrue: []int{0}, wantFalse: []int{-2, -1, 1, 2}},
		{source: "I == 0 || I == 2", wantTrue: []int{0, 2}, wantFalse: []int{-2, -1, 1}},
		{source: "I == 0 ? I # 1", wantTrue: []int{-2, -1, 1, 2}, wantFalse: []int{0}},
	} {
		t.Run(test.source, func(t *testing.T) {
			expression := riskGuardExpression(t, test.source)
			truth, falsity, ok := forExecutionBooleanDomains(expression, "I", domain, resolver)
			if !ok {
				t.Fatal("boolean domain was not resolved")
			}
			for _, value := range test.wantTrue {
				if !riskGuardContains(truth, value) {
					t.Fatalf("true domain %v does not contain %d", truth, value)
				}
			}
			for _, value := range test.wantFalse {
				if !riskGuardContains(falsity, value) {
					t.Fatalf("false domain %v does not contain %d", falsity, value)
				}
			}
			for value := -2; value <= 2; value++ {
				wantTrue := false
				for _, expected := range test.wantTrue {
					wantTrue = wantTrue || expected == value
				}
				if riskGuardContains(truth, value) != wantTrue {
					t.Fatalf("true domain membership for %d = %v, want %v", value, riskGuardContains(truth, value), wantTrue)
				}
				wantFalse := false
				for _, expected := range test.wantFalse {
					wantFalse = wantFalse || expected == value
				}
				if riskGuardContains(falsity, value) != wantFalse {
					t.Fatalf("false domain membership for %d = %v, want %v", value, riskGuardContains(falsity, value), wantFalse)
				}
			}
		})
	}
	if _, _, ok := forExecutionBooleanDomains(syntax.Ref{}, "I", domain, resolver); ok {
		t.Fatal("invalid expression received a boolean domain")
	}
}

func TestRiskGuardExecutionRelationsAndBoundaryArithmetic(t *testing.T) {
	for _, test := range []struct {
		operator string
		value    int
		wantOK   bool
		contains int
	}{
		{operator: "==", value: 2, wantOK: true, contains: 2},
		{operator: "!=", value: 2, wantOK: true, contains: 1},
		{operator: "<", value: math.MinInt, wantOK: true, contains: 0},
		{operator: ">", value: math.MaxInt, wantOK: true, contains: 0},
		{operator: ">=", value: 2, wantOK: true, contains: 2},
		{operator: "??", value: 2, wantOK: false},
	} {
		t.Run(test.operator, func(t *testing.T) {
			intervals, ok := CounterRelation(test.operator, test.value)
			if ok != test.wantOK {
				t.Fatalf("CounterRelation(%q) = %v, want %v", test.operator, ok, test.wantOK)
			}
			if ok && (test.operator == "<" && test.value == math.MinInt || test.operator == ">" && test.value == math.MaxInt) {
				if len(intervals) != 0 {
					t.Fatalf("boundary relation returned %v", intervals)
				}
			} else if ok && !riskGuardContains(intervals, test.contains) {
				t.Fatalf("relation intervals %v do not contain %d", intervals, test.contains)
			}
		})
	}
	if !forExecutionConditionCertain(riskGuardExpression(t, "1"), "I", newForExecutionGateResolver(nil)) {
		t.Fatal("constant condition was not certain")
	}
	if forExecutionConditionCertain(riskGuardExpression(t, "UNKNOWN()"), "I", newForExecutionGateResolver(nil)) {
		t.Fatal("unknown call was treated as a certain condition")
	}
}

func TestRiskGuardFlagDomainsRequireKnownMonotoneFlag(t *testing.T) {
	resolver := &forExecutionGateResolver{monotoneFlags: map[string]bool{"FLAG": true}, firstIteration: 0}
	known := riskGuardExpression(t, "FLAG == 1")
	truth, falsity, ok := forExecutionFlagBooleanDomains(known, resolver)
	if !ok || len(truth) == 0 || len(falsity) == 0 {
		t.Fatalf("known flag domains = %v/%v/%v", truth, falsity, ok)
	}
	if riskGuardContains(truth, 0) || !riskGuardContains(truth, 1) || !riskGuardContains(falsity, 0) || !riskGuardContains(falsity, 1) {
		t.Fatalf("monotone flag domain membership = %v/%v", truth, falsity)
	}
	unknown := riskGuardExpression(t, "OTHER == 1")
	if _, _, ok := forExecutionFlagBooleanDomains(unknown, resolver); ok {
		t.Fatal("unknown flag received a monotone domain")
	}
}

func TestRiskGuardReturnRegionComparisonIsTypeSafe(t *testing.T) {
	for _, test := range []struct {
		name                 string
		left, right          value.Value
		operator             string
		want, wantComparable bool
	}{
		{name: "equal integer", left: value.Constant(2), right: value.Constant(2), operator: "==", want: true, wantComparable: true},
		{name: "less integer", left: value.Constant(1), right: value.Constant(2), operator: "<", want: true, wantComparable: true},
		{name: "equal string", left: value.String("a"), right: value.String("a"), operator: "==", want: true, wantComparable: true},
		{name: "string ordering", left: value.String("a"), right: value.String("b"), operator: "<", wantComparable: false},
		{name: "mixed", left: value.String("1"), right: value.Constant(1), operator: "==", wantComparable: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, comparable := returnRegionValueCompare(test.left, test.operator, test.right)
			if got != test.want || comparable != test.wantComparable {
				t.Fatalf("comparison = %v/%v, want %v/%v", got, comparable, test.want, test.wantComparable)
			}
		})
	}
}

func TestRiskGuardSourceFragmentsFailClosedOnMalformedStructure(t *testing.T) {
	for _, test := range []struct {
		name string
		call func() bool
	}{
		{name: "incomplete case expression", call: func() bool { _, ok := guardedSafeRoots(&syntax.Arena{}, "CASE 0 +"); return ok }},
		{name: "incomplete range expression", call: func() bool { _, ok := guardedSafeRoots(&syntax.Arena{}, "CASE 0 TO ARG +"); return ok }},
		{name: "unterminated format", call: func() bool { _, ok := syntax.GuardedSafeFormatExpressions("%ARG"); return ok }},
		{name: "triple operator", call: func() bool { _, ok := syntax.GuardedSafeFormatExpressions("***"); return ok }},
		{name: "callback command", call: func() bool { _, ok := guardedSafeRoots(&syntax.Arena{}, "CALLTRAIN 1"); return ok }},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.call() {
				t.Fatal("malformed or effectful source was accepted")
			}
		})
	}
	if parts, ok := guardedSafeCaseExpressions("0 TO ARG, IS == ARG"); !ok || len(parts) != 3 {
		t.Fatalf("valid CASE fragments = %#v/%v", parts, ok)
	}
	if parts, ok := syntax.GuardedSafeFormatExpressions(`prefix %ARG%, suffix {%OTHER%}`); !ok || len(parts) != 2 {
		t.Fatalf("valid format fragments = %#v/%v", parts, ok)
	}
}

func TestRiskGuardFindAccessTracksOnlyRequestedOrdinal(t *testing.T) {
	arena := &syntax.Arena{}
	roots, ok := guardedSafeRoots(arena, "RESULT = VALUES:I + VALUES:I")
	if !ok {
		t.Fatal("array expression did not parse")
	}
	first, ok := guardedSafeFindAccess(roots, "VALUES", 0)
	if !ok || !first.value.Valid() {
		t.Fatal("first array access was not found")
	}
	second, ok := guardedSafeFindAccess(roots, "VALUES", 1)
	if !ok || !second.value.Valid() {
		t.Fatal("second array access was not found")
	}
	if _, ok := guardedSafeFindAccess(roots, "VALUES", 2); ok {
		t.Fatal("missing array ordinal was found")
	}
	if _, ok := guardedSafeFindAccess(roots, "VALUES", -1); ok {
		t.Fatal("negative array ordinal was found")
	}
}

func TestRiskGuardPureFormCaseBoundaries(t *testing.T) {
	if !pureFormSourceCase("0 TO ARG", map[string]bool{"ARG:0": true}, policy.DefaultNamePolicy()) {
		t.Fatal("pure case range was rejected")
	}
	if pureFormSourceCase("0 TO UNKNOWN", map[string]bool{"ARG:0": true}, policy.DefaultNamePolicy()) {
		t.Fatal("unknown case range was accepted")
	}
}
