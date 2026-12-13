package proof

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestReturnGuardPredicateSupportsIntegerRelations(t *testing.T) {
	arena := flowir.NewExprArena()
	id, ok := flowir.ParseExprInto(arena, `F(LOCAL) < 3`)
	if !ok {
		t.Fatal("predicate expression did not parse")
	}
	predicate, name, ok := parseReturnGuardPredicate(arena, id, "LOCAL")
	if !ok || name != "F" || !predicate.Matches(interval(2, 2)) || predicate.Matches(interval(3, 3)) {
		t.Fatalf("predicate=%#v name=%q ok=%v", predicate, name, ok)
	}
}

func TestReturnGuardPredicateHonorsExactCounterNames(t *testing.T) {
	policy := pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchExact, Functions: pkpolicy.NameMatchExact, Labels: pkpolicy.NameMatchExact, Configured: true}
	arena := flowir.NewExprArena()
	id, ok := flowir.ParseExprInto(arena, `F(local) < 3`)
	if !ok {
		t.Fatal("predicate expression did not parse")
	}
	if _, _, ok := parseReturnGuardPredicate(arena, id, "LOCAL", policy); ok {
		t.Fatal("exact-distinct counter name was accepted")
	}
	id, ok = flowir.ParseExprInto(arena, `F(LOCAL) < 3`)
	if !ok {
		t.Fatal("matching predicate expression did not parse")
	}
	if _, name, ok := parseReturnGuardPredicate(arena, id, "LOCAL", policy); !ok || name != "F" {
		t.Fatalf("exact matching counter was rejected: name=%q ok=%v", name, ok)
	}
}

func TestReturnGuardPredicateRejectsOrderedStringRelation(t *testing.T) {
	arena := flowir.NewExprArena()
	id, ok := flowir.ParseExprInto(arena, `F(LOCAL) < "item"`)
	if !ok {
		t.Fatal("predicate expression did not parse")
	}
	if _, _, ok := parseReturnGuardPredicate(arena, id, "LOCAL"); ok {
		t.Fatal("ordered string predicate was accepted")
	}
}

func TestReturnGuardPredicateIntegerBoundaries(t *testing.T) {
	for _, test := range []struct {
		op       string
		value    int
		selected bool
	}{
		{"<", 2, true}, {"<", 3, false}, {"<=", 3, true}, {">", 3, false}, {">", 4, true}, {">=", 3, true},
	} {
		arena := flowir.NewExprArena()
		source := "F(LOCAL) " + test.op + " 3"
		if test.op == "<" {
			source = "3 > F(LOCAL)"
		}
		id, ok := flowir.ParseExprInto(arena, source)
		if !ok {
			t.Fatalf("operator %s did not parse", test.op)
		}
		predicate, _, ok := parseReturnGuardPredicate(arena, id, "LOCAL")
		if !ok || predicate.Matches(interval(test.value, test.value)) != test.selected {
			t.Fatalf("operator %s value %d: predicate=%#v ok=%v", test.op, test.value, predicate, ok)
		}
	}
}

func TestReturnGuardPredicateIntegerExtremes(t *testing.T) {
	arena := flowir.NewExprArena()
	id, ok := flowir.ParseExprInto(arena, "F(LOCAL) >= 0")
	if !ok {
		t.Fatal("extreme predicate did not parse")
	}
	predicate, _, ok := parseReturnGuardPredicate(arena, id, "LOCAL")
	if !ok || !predicate.Matches(constant(flowir.IntMax())) || predicate.Matches(constant(flowir.IntMin())) {
		t.Fatalf("predicate=%#v ok=%v", predicate, ok)
	}
	if predicate.Matches(interval(-1, 1)) {
		t.Fatal("mixed interval was treated as an exact relational result")
	}
}

func TestReturnGuardPredicateSupportsAffineActual(t *testing.T) {
	arena := flowir.NewExprArena()
	id, ok := flowir.ParseExprInto(arena, "F(LOCAL + 1) < 3")
	if !ok {
		t.Fatal("affine predicate did not parse")
	}
	predicate, _, ok := parseReturnGuardPredicate(arena, id, "LOCAL")
	if !ok || predicate.offset != 1 || !predicate.Matches(constant(1)) {
		t.Fatalf("predicate=%#v ok=%v", predicate, ok)
	}
	arena = flowir.NewExprArena()
	id, ok = flowir.ParseExprInto(arena, "F(LOCAL + 1) < 3 && F(LOCAL) < 4")
	if !ok {
		t.Fatal("composite affine predicate did not parse")
	}
	predicate, _, ok = parseReturnGuardPredicate(arena, id, "LOCAL")
	if !ok {
		t.Fatal("different call offsets were rejected")
	}
	offsets := predicate.AffineOffsets()
	if len(offsets) != 2 || offsets[0] != 0 || offsets[1] != 1 {
		t.Fatalf("offsets=%v", offsets)
	}
	if value, known := predicate.MatchValues(func(offset int) (abstractValue, bool) {
		return constant(offset + 2), true
	}); !known || value {
		t.Fatalf("composite result=%v/%v", value, known)
	}
}

func TestReturnGuardPredicateConstantTerms(t *testing.T) {
	for _, source := range []string{"1 && F(LOCAL) < 3", "0 || F(LOCAL) < 3", "!0 && F(LOCAL) < 3"} {
		arena := flowir.NewExprArena()
		id, ok := flowir.ParseExprInto(arena, source)
		if !ok {
			t.Fatalf("%q did not parse", source)
		}
		predicate, name, ok := parseReturnGuardPredicate(arena, id, "LOCAL")
		if !ok || name != "F" || len(predicate.AffineOffsets()) != 1 {
			t.Fatalf("%q predicate=%#v name=%q ok=%v", source, predicate, name, ok)
		}
	}
	for _, source := range []string{"1", "1/0 && F(LOCAL) < 3"} {
		arena := flowir.NewExprArena()
		id, ok := flowir.ParseExprInto(arena, source)
		if !ok {
			t.Fatalf("%q did not parse", source)
		}
		if _, _, ok := parseReturnGuardPredicate(arena, id, "LOCAL"); ok {
			t.Fatalf("%q was accepted", source)
		}
	}
	arena := flowir.NewExprArena()
	id, _ := flowir.ParseExprInto(arena, "0 && F(LOCAL) < 3")
	predicate, _, ok := parseReturnGuardPredicate(arena, id, "LOCAL")
	if !ok {
		t.Fatal("false constant guard was rejected")
	}
	called := false
	if value, known := predicate.MatchValues(func(int) (abstractValue, bool) {
		called = true
		return abstractValue{}, false
	}); !known || value || called {
		t.Fatalf("short-circuit result=%v/%v called=%v", value, known, called)
	}
}

func TestReturnGuardConstantExpressionFailures(t *testing.T) {
	for _, source := range []string{
		"F(LOCAL) < (1/0 && 0)", "F(LOCAL) < ((9223372036854775807+1) && 0)",
		"F(LOCAL+(1/0 && 0)) < 3", "F(LOCAL) < UNKNOWN()", "F(LOCAL+UNKNOWN) < 3",
		"F(LOCAL+1) < 3 && OTHER(LOCAL+2) < 4",
	} {
		arena := flowir.NewExprArena()
		id, ok := flowir.ParseExprInto(arena, source)
		if !ok {
			t.Fatalf("fixture did not parse: %s", source)
		}
		if _, _, ok := parseReturnGuardPredicate(arena, id, "LOCAL"); ok {
			t.Fatalf("unsafe/unsupported guard accepted: %s", source)
		}
	}
	for _, source := range []string{"F(LOCAL) < 1+2", "F(LOCAL+(2*3-5)) < (6/2)", "F(1+LOCAL) < -(1-4)"} {
		arena := flowir.NewExprArena()
		id, ok := flowir.ParseExprInto(arena, source)
		if !ok {
			t.Fatal(source)
		}
		guard, _, ok := parseReturnGuardPredicate(arena, id, "LOCAL")
		if !ok || !guard.Matches(constant(2)) || guard.Matches(constant(3)) {
			t.Fatalf("constant expression mismatch: %s", source)
		}
	}
}
