package engine

import (
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	source2 "github.com/prepaser/eracheck/internal/proofkernel/source"

	"testing"

	gate2 "github.com/prepaser/eracheck/internal/proofkernel/summary/gate"
)

func TestRiskCoverageBranchReturnNilAndRefGuards(t *testing.T) {
	var empty SummaryCallCapability
	if empty.HasBranchReturn() || empty.HasRefParameters() || empty.ReadOnlyRefParameter(0) || empty.BranchReturnRefIndex() != -1 {
		t.Fatal("empty branch capability exposed state")
	}
	gate := gate2.BranchReturnGate{}
	if value, ok := gate.Evaluate(nil); ok || value != Unknown() {
		t.Fatalf("empty branch evaluation = %#v/%v", value, ok)
	}
	function := branchDefaultFunction("@F(VALUE = 3)", []string{"VALUE"}, []string{
		"IF VALUE == 3", "RETURNF 7", "ELSE", "RETURNF 0", "ENDIF",
	})
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
	bundle := SummaryCallCapability{Capability: verification.Capability, Revision: SummaryFunctionRevision(function)}
	if bundle.BranchReturnRefIndex() != -1 || bundle.HasRefParameters() || !bundle.HasBranchReturn() {
		t.Fatal("scalar branch capability classification is wrong")
	}
	if actuals, ok := bundle.BranchReturnActuals([]value2.Value{String("x")}); ok || actuals != nil {
		t.Fatalf("string branch actuals = %#v/%v", actuals, ok)
	}
}

func TestRiskCoverageSummaryIndexAndDependencyInputGuards(t *testing.T) {
	expressions := newSummaryExpressionCache()
	for source, want := range map[string]bool{
		"INDEX + 2":            true,
		"INDEX * (OFFSET - 1)": true,
		"INDEX / 2":            false,
		"UNKNOWN()":            false,
	} {
		expression, ok := expressions.parse(source)
		if !ok {
			t.Fatalf("expression did not parse: %q", source)
		}
		_, _, encoded := summaryIndexExpressionEncoding(expression)
		if encoded != want {
			t.Fatalf("index encoding %q = %v, want %v", source, encoded, want)
		}
	}
	capability := parameterizedApplicationFixture("F").Capability
	revision := capability.SourceRevision()
	for source, want := range map[string]bool{
		"IF F(1)":     true,
		"PRINTL F(1)": false,
		"IF F(1":      false,
	} {
		facts, ok := SummaryCallDependencies(source, capability, revision)
		if ok != want || !want && facts != nil {
			t.Fatalf("dependencies %q = %#v/%v, want %v", source, facts, ok, want)
		}
	}
	if facts, ok := SummaryCallDependencies("IF F(1)", capability, source2.Revision{}); ok || facts != nil {
		t.Fatal("stale summary dependency revision was accepted")
	}
}
