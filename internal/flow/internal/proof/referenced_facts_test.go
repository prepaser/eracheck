package proof

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestDependencyMergePreservesCanonicalUnion(t *testing.T) {
	groups := []string{"", "A", "B", "A\x1fB", "A\x1fC", "B\x1fD", "A\x1fB\x1fC", "B\x1fA", "A\x1fA", "A\x1f\x1fB"}
	for _, left := range groups {
		for _, right := range groups {
			if left == "" || right == "" || left == right {
				continue
			}
			names := strings.Split(left+"\x1f"+right, "\x1f")
			slices.Sort(names)
			names = slices.DeleteFunc(slices.Compact(names), func(name string) bool { return name == "" })
			if got, want := flowvalue.MergeDependencies(left, right), strings.Join(names, "\x1f"); got != want {
				t.Fatalf("merge(%q, %q) = %q, want %q", left, right, got, want)
			}
		}
	}
}

func TestReferencedSummaryClosureHandlesCycles(t *testing.T) {
	facts := flowvalue.Env{}
	for name, source := range map[string]string{"A": "B() + C()", "B": "C()", "C": "A()", "UNUSED": "D()"} {
		operand := flowir.NewOperandIRIn(flowir.NewExprArena(), source)
		facts["$SUMMARY:"+name] = flowvalue.Value{Expression: flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}}
	}
	referenced := map[string]bool{"A": true}
	floweval.ExpandReferencedFacts(referenced, facts)
	if len(referenced) != 3 || !referenced["A"] || !referenced["B"] || !referenced["C"] {
		t.Fatalf("referenced closure = %v", referenced)
	}
}

func TestReferencedSummaryClosureStopsAtCertifiedReturn(t *testing.T) {
	operand := flowir.NewOperandIRIn(flowir.NewExprArena(), "B()")
	facts := flowvalue.Env{
		"$FUNC:A":    flowvalue.Constant(1),
		"$SUMMARY:A": {Expression: flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}},
	}
	referenced := map[string]bool{"A": true}
	floweval.ExpandReferencedFacts(referenced, facts)
	if referenced["B"] {
		t.Fatal("expanded a return expression bypassed by its certified result")
	}
	facts["$FUNC:A"] = flowvalue.Interval(0, 1)
	floweval.ExpandReferencedFacts(referenced, facts)
	if !referenced["B"] {
		t.Fatal("omitted a nested call that could refine an interval result")
	}
}

func BenchmarkReferencedSummaryChain(b *testing.B) {
	for _, count := range []int{100, 400, 800} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			facts := flowvalue.Env{}
			for index := 0; index < count; index++ {
				operand := flowir.NewOperandIRIn(flowir.NewExprArena(), fmt.Sprintf("F%d()", index+1))
				facts[fmt.Sprintf("$SUMMARY:F%d", index)] = flowvalue.Value{Expression: flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				referenced := map[string]bool{"F0": true}
				floweval.ExpandReferencedFacts(referenced, facts)
				if len(referenced) != count+1 {
					b.Fatalf("closure size = %d", len(referenced))
				}
			}
		})
	}
}
