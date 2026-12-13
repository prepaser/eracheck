package loop

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestReturnRegionPredicateSupportsIntegerRelations(t *testing.T) {
	gate := regionPredicateTestGate(policy.DefaultNamePolicy())
	arena := syntax.NewArena()
	expression, ok := syntax.ParseDefault(arena, `F(ARG) < 3`)
	if !ok || !regionPredicateValid(expression, gate, "ARG") {
		t.Fatal("integer relation predicate was rejected")
	}
	if selected, ok := regionPredicateValue(expression, pkvalue.Constant(2)); !ok || !selected {
		t.Fatalf("value 2: selected=%v ok=%v", selected, ok)
	}
	if selected, ok := regionPredicateValue(expression, pkvalue.Constant(3)); !ok || selected {
		t.Fatalf("value 3: selected=%v ok=%v", selected, ok)
	}
}

func TestReturnRegionPredicateHonorsExactFormalNames(t *testing.T) {
	names := policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}
	gate := regionPredicateTestGate(names)
	arena := syntax.NewArena()
	expression, ok := syntax.Parse(arena, `F(Arg) < 3`, names, policy.DefaultSyntaxPolicy())
	if !ok || regionPredicateValid(expression, gate, "ARG") {
		t.Fatal("exact-distinct formal name was accepted")
	}
	expression, ok = syntax.Parse(arena, `F(ARG) < 3`, names, policy.DefaultSyntaxPolicy())
	if !ok || !regionPredicateValid(expression, gate, "ARG") {
		t.Fatal("exact matching formal name was rejected")
	}
}

func TestReturnRegionPredicateRejectsOrderedStringRelations(t *testing.T) {
	gate := regionPredicateTestGate(policy.DefaultNamePolicy())
	arena := syntax.NewArena()
	expression, ok := syntax.ParseDefault(arena, `F(ARG) < "item"`)
	if !ok {
		t.Fatal("predicate expression did not parse")
	}
	if regionPredicateValid(expression, gate, "ARG") {
		t.Fatal("ordered string relation was accepted")
	}
}

func TestReturnRegionPredicateIntegerBoundaries(t *testing.T) {
	gate := regionPredicateTestGate(policy.DefaultNamePolicy())
	for _, test := range []struct {
		op       string
		value    int
		selected bool
	}{
		{"<", 2, true}, {"<", 3, false}, {"<=", 3, true}, {">", 3, false}, {">", 4, true}, {">=", 3, true},
	} {
		arena := syntax.NewArena()
		source := "F(ARG) " + test.op + " 3"
		if test.op == "<" {
			source = "3 > F(ARG)"
		}
		expression, ok := syntax.ParseDefault(arena, source)
		if !ok || !regionPredicateValid(expression, gate, "ARG") {
			t.Fatalf("operator %s rejected", test.op)
		}
		selected, ok := regionPredicateValue(expression, pkvalue.Constant(test.value))
		if !ok || selected != test.selected {
			t.Fatalf("operator %s value %d: selected=%v ok=%v", test.op, test.value, selected, ok)
		}
	}
}

func TestReturnRegionPredicateIntegerExtremesAndIntervals(t *testing.T) {
	gate := regionPredicateTestGate(policy.DefaultNamePolicy())
	arena := syntax.NewArena()
	expression, ok := syntax.ParseDefault(arena, "F(ARG) >= 0")
	if !ok || !regionPredicateValid(expression, gate, "ARG") {
		t.Fatal("extreme predicate rejected")
	}
	for _, value := range []int{valueMinInt(), valueMaxInt()} {
		selected, ok := regionPredicateValue(expression, pkvalue.Constant(value))
		if !ok || selected != (value >= 0) {
			t.Fatalf("value %d: selected=%v ok=%v", value, selected, ok)
		}
	}
	if selected, ok := regionPredicateValue(expression, pkvalue.Interval(-1, 1)); ok || selected {
		t.Fatal("non-exact integer interval was evaluated as a predicate")
	}
}

func TestReturnRegionPredicateSupportsAffineActualAndRejectsMismatchedOffset(t *testing.T) {
	gate := regionPredicateTestGate(policy.DefaultNamePolicy())
	arena := syntax.NewArena()
	expression, ok := syntax.ParseDefault(arena, "F(ARG + 1) < 3")
	if !ok || !regionPredicateValid(expression, gate, "ARG") {
		t.Fatal("affine predicate rejected")
	}
	if offset, ok := regionPredicateOffset(expression, gate, "ARG"); !ok || offset != 1 {
		t.Fatalf("offset=%d ok=%v", offset, ok)
	}
	arena = syntax.NewArena()
	expression, ok = syntax.ParseDefault(arena, "F(ARG + 1) < 3 && F(ARG) < 4")
	if !ok || !regionPredicateValid(expression, gate, "ARG") {
		t.Fatal("mismatched affine offsets were rejected")
	}
	offsets, ok := regionPredicateOffsets(expression, gate, "ARG")
	if !ok || len(offsets) != 2 || offsets[0] != 0 || offsets[1] != 1 {
		t.Fatalf("offsets=%v ok=%v", offsets, ok)
	}
	if value, known := regionPredicateValues(expression, "ARG", func(offset int) (pkvalue.Value, bool) {
		return pkvalue.Constant(offset + 2), true
	}); !known || value {
		t.Fatalf("composite result=%v/%v", value, known)
	}
}

func TestReturnRegionPredicateConstantTerms(t *testing.T) {
	gate := regionPredicateTestGate(policy.DefaultNamePolicy())
	for _, source := range []string{"1 && F(ARG) < 3", "0 || F(ARG) < 3", "!0 && F(ARG) < 3"} {
		arena := syntax.NewArena()
		expression, ok := syntax.ParseDefault(arena, source)
		if !ok || !regionPredicateValid(expression, gate, "ARG") {
			t.Fatalf("%q was rejected", source)
		}
		offsets, ok := regionPredicateOffsets(expression, gate, "ARG")
		if !ok || len(offsets) != 1 || offsets[0] != 0 {
			t.Fatalf("%q offsets=%v ok=%v", source, offsets, ok)
		}
	}
	for _, source := range []string{"1", "1/0 && F(ARG) < 3"} {
		arena := syntax.NewArena()
		expression, ok := syntax.ParseDefault(arena, source)
		if !ok {
			t.Fatalf("%q did not parse", source)
		}
		if regionPredicateValid(expression, gate, "ARG") {
			t.Fatalf("%q was accepted", source)
		}
	}
	arena := syntax.NewArena()
	expression, _ := syntax.ParseDefault(arena, "0 && F(ARG) < 3")
	called := false
	if value, known := regionPredicateValues(expression, "ARG", func(int) (pkvalue.Value, bool) {
		called = true
		return pkvalue.Unknown(), false
	}); !known || value || called {
		t.Fatalf("short-circuit result=%v/%v called=%v", value, known, called)
	}
}

func TestReturnRegionPredicateEndToEndWitnessStatuses(t *testing.T) {
	for _, predicate := range []string{"ITEM_LABEL(LOCAL) > 0", "0 < ITEM_LABEL(LOCAL)", "!(ITEM_LABEL(LOCAL) <= 0)", "ITEM_LABEL(LOCAL) >= 1 && ITEM_LABEL(LOCAL) < 2"} {
		for _, test := range []struct {
			last   string
			offset bool
			want   RangeAccessStatus
		}{
			{"32", false, RangeAccessSafe}, {"60", false, RangeAccessUnknown}, {"32", true, RangeAccessRisk},
		} {
			index := "LOCAL"
			if test.offset {
				index = "LOCAL + 60"
			}
			condition := "(" + predicate + ") && ITEM_VALUES:(" + index + ")"
			w := regionForFixture([]string{"SIF " + condition, "LOCAL:3++"}, test.last)
			lines := append([]pksource.Line(nil), w.Scope.source.lines...)
			replace := strings.NewReplacer("#FUNCTIONS", "#FUNCTION", `RETURNF "item"`, "RETURNF 1", `RETURNF ""`, "RETURNF 0")
			for i := range lines {
				lines[i].Text = replace.Replace(lines[i].Text)
			}
			source := CompileSource("MAIN.ERB", lines)
			w.Scope, _ = source.Bind(source.Digest(), 2, 3)
			w.Guard.Source = condition
			w.Guard.Gate = regionGateFromSource(source, "ITEM_LABEL")
			w.Guard.Callee = w.Guard.Gate.identity
			if test.offset {
				w.Range.IndexSource, w.Index.Source = index, index
				w.Index.Nodes = append(w.Index.Nodes, expr.ExprNode{Kind: expr.ExprInteger, Value: pkvalue.Constant(60), Provenance: expr.LiteralProvenance}, expr.ExprNode{Kind: expr.ExprBinary, Symbol: "+", Left: 1, Right: 2})
				w.Index.Root = 3
			}
			if status, failure := AssessReturnRegionFor(w); status != test.want {
				t.Fatalf("%s last=%s offset=%v: status=%v want=%v failure=%+v", predicate, test.last, test.offset, status, test.want, failure)
			}
		}
	}
}

func TestReturnRegionPredicateEndToEndAffineWitnesses(t *testing.T) {
	w := regionForFixture([]string{`SIF ITEM_LABEL(LOCAL - 1) != "" && ITEM_VALUES:(LOCAL)`, "LOCAL:3++"}, "32")
	w.Guard.Source = `ITEM_LABEL(LOCAL - 1) != "" && ITEM_VALUES:(LOCAL)`
	if status, failure := AssessReturnRegionFor(w); status != RangeAccessSafe {
		t.Fatalf("affine safe status=%v failure=%+v", status, failure)
	}
	risk := regionForFixture([]string{`SIF ITEM_LABEL(LOCAL + 1) != "" && ITEM_VALUES:(LOCAL + 60)`, "LOCAL:3++"}, "32")
	risk.Guard.Source = `ITEM_LABEL(LOCAL + 1) != "" && ITEM_VALUES:(LOCAL + 60)`
	risk.Range.IndexSource, risk.Index.Source = "LOCAL + 60", "LOCAL + 60"
	risk.Index.Nodes = append(risk.Index.Nodes, expr.ExprNode{Kind: expr.ExprInteger, Value: pkvalue.Constant(60), Provenance: expr.LiteralProvenance}, expr.ExprNode{Kind: expr.ExprBinary, Symbol: "+", Left: 1, Right: 2})
	risk.Index.Root = 3
	if status, _ := AssessReturnRegionFor(risk); status != RangeAccessRisk {
		t.Fatalf("affine risk status=%v", status)
	}
	unknown := regionForFixture([]string{`SIF ITEM_LABEL(LOCAL + 9223372036854775807) != "" && ITEM_VALUES:(LOCAL)`, "LOCAL:3++"}, "60")
	unknown.Guard.Source = `ITEM_LABEL(LOCAL + 9223372036854775807) != "" && ITEM_VALUES:(LOCAL)`
	if status, _ := AssessReturnRegionFor(unknown); status != RangeAccessUnknown {
		t.Fatalf("affine later status=%v", status)
	}
}

func TestReturnRegionConstantExpressionFailures(t *testing.T) {
	gate := regionPredicateTestGate(policy.DefaultNamePolicy())
	for _, source := range []string{"F(ARG) < (1/0 && 0)", "F(ARG) < ((9223372036854775807+1) && 0)", "F(ARG+(1/0 && 0)) < 3", "F(ARG) < UNKNOWN()", "F(ARG+UNKNOWN) < 3", "F(ARG) < 3 && OTHER(ARG) < 4"} {
		expression, ok := syntax.ParseDefault(syntax.NewArena(), source)
		if !ok {
			t.Fatal(source)
		}
		if regionPredicateValid(expression, gate, "ARG") {
			t.Fatalf("unsafe guard certified: %s", source)
		}
	}
	for _, source := range []string{"F(ARG) < 1+2", "F(ARG+(2*3-5)) < (6/2)", "F(1+ARG) < -(1-4)"} {
		expression, ok := syntax.ParseDefault(syntax.NewArena(), source)
		if !ok || !regionPredicateValid(expression, gate, "ARG") {
			t.Fatal(source)
		}
		selected, known := regionPredicateValue(expression, pkvalue.Constant(2))
		if !known || !selected {
			t.Fatal(source)
		}
	}
}

func regionPredicateTestGate(names policy.NamePolicy) ReturnRegionsGate {
	texts := []string{"@F(ARG)", "#FUNCTION", "IF ARG", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF"}
	lines := make([]pksource.Line, len(texts))
	for i, text := range texts {
		lines[i] = pksource.Line{ID: uint64(i + 1), Active: true, Text: text}
	}
	snapshot, _ := pksource.InspectFileFunctionSnapshot("F.ERB", lines, "F", names)
	return AuthenticateReturnRegions(snapshot)
}
func valueMinInt() int { return pkvalue.MinInt() }
func valueMaxInt() int { return pkvalue.MaxInt() }
