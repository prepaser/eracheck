package engine

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestSummaryVerifierRejectsFaultReturnClaims(t *testing.T) {
	for _, source := range []string{
		"(1 / 0) && 0", "(1 % 0) || 1", "-(1 / 0)", "1 ? (1 / 0) # 0",
		"ABS(1 / 0) && 0", "(9223372036854775807 + 1) && 0",
	} {
		t.Run(source, func(t *testing.T) {
			f := SummaryFunction{
				Name: "F", Header: "@F", ReturnDirective: "#FUNCTION",
				CFG:         graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF " + source}}},
				ClaimReturn: Constant(0), ClaimMayReturn: true, ClaimPure: true,
			}
			verified := VerifySummaryClaims([]SummaryFunction{f}, nil)["F"]
			if verified.Fields&SummaryReturnValue != 0 {
				t.Fatalf("fault/unknown return certified: %b", verified.Fields)
			}
		})
	}
}

func TestSummaryVerifierKeepsSkippedFaults(t *testing.T) {
	for source, want := range map[string]int{
		"0 && (1 / 0)": 0, "1 || (1 / 0)": 1,
		"0 !& (1 / 0)": 1, "1 !| (1 / 0)": 0,
		"1 ? 7 # (1 / 0)": 7, "0 ? (1 / 0) # 8": 8,
	} {
		f := SummaryFunction{
			Name: "F", Header: "@F", ReturnDirective: "#FUNCTION",
			CFG:         graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF " + source}}},
			ClaimReturn: Constant(want), ClaimMayReturn: true, ClaimPure: true,
		}
		if fields := VerifySummaryFields([]SummaryFunction{f}, nil)["F"]; fields&SummaryReturnValue == 0 {
			t.Fatalf("%s: skipped fault lost return value: %b", source, fields)
		}
	}
}

func TestSummaryVerifierRejectsValuesAfterFaultPrefix(t *testing.T) {
	f := SummaryFunction{
		Name: "F", Header: "@F(ARG)", ReturnDirective: "#FUNCTION",
		Parameters: []string{"ARG"}, RefParameters: []bool{true}, Declarations: []string{"#DIM REF ARG"},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "ARG:0 = 7"}, {Source: "LOCAL = (1 / 0) && 0"}, {Source: "RETURNF 0"},
		}},
		ClaimReturn: Constant(0), ClaimMayReturn: true, ClaimPure: false,
		ClaimRefValues: map[int]value.Value{0: Constant(7)},
	}
	v := VerifySummaryClaims([]SummaryFunction{f}, nil)["F"]
	if v.Fields&SummaryReturnValue != 0 || v.RefValues[0] {
		t.Fatalf("values crossed a fault: %+v", v)
	}
	if v.Fields&SummaryMayReturn == 0 {
		t.Fatal("fault was used to change conservative returnability")
	}
}

func TestSummaryBoundExpressionPreservesFaultStatus(t *testing.T) {
	for source, want := range map[string]compactConstantState{
		"(ARG / 0) && 0": compactConstantFault,
		"0 && (ARG / 0)": compactConstantKnown,
		"ABS(ARG / 0)":   compactConstantFault,
	} {
		if !withSourceExpression(source, func(expression summaryExprRef) bool {
			got := evalSummaryResult(expression, []string{"ARG"}, []value.Value{Constant(2)}, []bool{false}, nil)
			if got.state != want {
				t.Fatalf("%s: got %d want %d", source, got.state, want)
			}
			return true
		}) {
			t.Fatalf("could not parse %q", source)
		}
	}
}
