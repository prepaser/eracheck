package proof

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestMissingProofEvidenceFailsEveryClaimKind(t *testing.T) {
	for kind := flowreport.ProofClaimKind(0); kind <= flowreport.ProofClaimKindCount; kind++ {
		valid, failure := verifyProofClaimWithFailure(proofClaim{kind: kind})
		if valid || failure.stage == "" || failure.reason == "" {
			t.Fatalf("missing witness for kind %d: %v %+v", kind, valid, failure)
		}
	}
}

func TestProofClaimMutationsRetainFailureBoundary(t *testing.T) {
	expr := func(source string) flowir.ExprRef {
		op := newOperandIR(source)
		return flowir.ExprRef{Arena: op.arena, ID: op.expression}
	}
	condition := proofClaim{kind: flowreport.ProofCondition, value: constant(1), truth: true, expression: expr("X"), expressionSource: "X", state: mapStateView{values: abstractEnv{"X": constant(1)}}}
	arrayDeclarations := testArrayDeclarationSource("A", 4)
	arrayEvidence, _ := arrayDeclarations.Lookup("A")
	array := proofClaim{kind: flowreport.ProofOutOfBounds, value: constant(4), limit: 4, expression: expr("X"), evaluation: expr("A:X"), evaluationSource: "A:X", arrayName: "A", dimension: 0, arrayEvidence: arrayEvidence, state: mapStateView{values: abstractEnv{"X": constant(4)}}}
	character := proofClaim{kind: flowreport.ProofCharacterFailure, value: constant(3), limit: 3, expression: expr("X"), expressionSource: "X", state: mapStateView{values: abstractEnv{"X": constant(3), "CHARANUM": constant(3)}}}
	named := proofClaim{kind: flowreport.ProofNamedRangeFailure, value: constant(-1), second: constant(2), limit: 4, expression: expr("S"), secondExpression: expr("E"), evaluation: expr(`VARSETEX("N",0,0,S,E)`), evaluationSource: `VARSETEX("N",0,0,S,E)`, state: mapStateView{values: abstractEnv{"S": constant(-1), "E": constant(2), "X": constant(0), flowvalue.AbstractEmueraEMProfileFact: constant(1)}}, summaryDeclarations: namedRangeSummaryDeclarations()}
	for _, original := range []proofClaim{condition, array, character, named} {
		if valid, failure := verifyProofClaimWithFailure(original); !valid {
			t.Fatalf("base claim %d: %+v", original.kind, failure)
		}
	}
	for _, test := range []struct {
		name   string
		base   proofClaim
		mutate func(*proofClaim)
		reason string
	}{
		{"condition-source", condition, func(c *proofClaim) { c.expressionSource = "" }, "missing-expression-source"},
		{"condition-interval", condition, func(c *proofClaim) {
			c.value = interval(0, 1)
			c.state = mapStateView{values: abstractEnv{"X": c.value}}
		}, "value-not-constant"},
		{"condition-truth", condition, func(c *proofClaim) { c.truth = false }, "truth-mismatch"},
		{"array-source", array, func(c *proofClaim) { c.evaluationSource = "" }, "missing-evaluation-source"},
		{"array-value", array, func(c *proofClaim) { c.value = constant(5) }, "index-value-mismatch"},
		{"array-limit", array, func(c *proofClaim) { c.limit = 0 }, "invalid-array-limit"},
		{"array-kind", array, func(c *proofClaim) {
			c.value = stringConstant("4")
			c.state = mapStateView{values: abstractEnv{"X": c.value}}
		}, "index-value-unknown"},
		{"array-overlap", array, func(c *proofClaim) { c.limit = 10 }, "index-range-overlaps-array"},
		{"array-binding", array, func(c *proofClaim) { c.arrayName = "B" }, "evaluated-index-not-certified"},
		{"character-source", character, func(c *proofClaim) { c.expressionSource = "" }, "missing-expression-source"},
		{"character-value", character, func(c *proofClaim) { c.value = constant(4) }, "value-mismatch"},
		{"character-count", character, func(c *proofClaim) { c.limit = 4 }, "character-count-mismatch"},
		{"character-range", character, func(c *proofClaim) {
			c.value = interval(3, 4)
			c.state = mapStateView{values: abstractEnv{"X": c.value, "CHARANUM": constant(3)}}
		}, "value-not-constant"},
		{"named-source", named, func(c *proofClaim) { c.evaluationSource = "" }, "missing-evaluation-source"},
		{"named-start-binding", named, func(c *proofClaim) { c.expression = expr("E") }, "named-range-start-not-bound"},
		{"named-end-binding", named, func(c *proofClaim) { c.secondExpression = expr("X") }, "named-range-end-not-bound"},
		{"named-start-value", named, func(c *proofClaim) { c.value = constant(0) }, "named-range-start-mismatch"},
		{"named-end-value", named, func(c *proofClaim) { c.second = constant(3) }, "named-range-end-mismatch"},
		{"named-limit", named, func(c *proofClaim) { c.limit = 0 }, "named-range-bounds-invalid"},
	} {
		t.Run(test.name, func(t *testing.T) {
			claim := test.base
			test.mutate(&claim)
			valid, failure := verifyProofClaimWithFailure(claim)
			if valid || failure.reason != test.reason || failure.stage == "" {
				t.Fatalf("mutated claim: %v %+v", valid, failure)
			}
		})
	}
}
