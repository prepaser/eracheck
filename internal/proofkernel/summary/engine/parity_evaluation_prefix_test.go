package engine

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func TestZeroDivisionAfterCertifiedNormalCall(t *testing.T) {
	for _, expression := range []string{"ARG + 1", "1 / ARG"} {
		function := normalCompletionFixture("F", expression)
		function.ClaimExpression, function.ClaimDependencies, function.ClaimPure = expression, []uint64{1}, true
		verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
		bundle := SummaryCallCapability{Capability: verification.Capability, Revision: SummaryFunctionRevision(function)}
		c := expr.ExprCertificate{Nodes: []expr.ExprNode{{},
			{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(0)},
			{Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "F", Count: 1},
			{Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: Constant(1)},
			{Kind: expr.ExprBinary, Symbol: "/", Left: 3, Right: 1},
			{Kind: expr.ExprBinary, Symbol: "+", Left: 2, Right: 4},
		}, Root: 5, Args: []uint32{1}, Summaries: summaryApplicationFacts{"F": bundle}}
		if got, want := expr.HasZeroDivision(c), expression == "ARG + 1"; got != want {
			t.Errorf("%s: zero divisor after call=%v, want %v", expression, got, want)
		}
	}
}
