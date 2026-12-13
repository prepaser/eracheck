package engine

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestSummaryPrefixFailureDoesNotCertifyReturn(t *testing.T) {
	for _, prefix := range []string{
		"ARG / 0", "ARG % 0", "ARG ? (1 / 0) # (2 / 0)",
		"(-9223372036854775807 - 1) / -1",
	} {
		f := SummaryFunction{
			Name: "F", Header: "@F(ARG)", ReturnDirective: "#FUNCTION",
			Parameters: []string{"ARG"}, RefParameters: []bool{false},
			CFG:         graph.CFGCertificate{Nodes: []graph.Node{{Source: "LOCAL = " + prefix}, {Source: "RETURNF 0"}}},
			ClaimReturn: Constant(0), ClaimMayReturn: true,
		}
		claim := VerifySummaryClaims([]SummaryFunction{f}, nil)["F"]
		if claim.Fields&SummaryReturnValue != 0 {
			t.Errorf("return certified after %s", prefix)
		}
		if claim.Fields&SummaryMayReturn == 0 {
			t.Errorf("failure changed conservative returnability for %s", prefix)
		}
	}
}

func TestSummaryFaultUsesBothUnknownConditionalArms(t *testing.T) {
	for source, want := range map[string]bool{
		"ARG ? (1 / 0) # (2 / 0)": true,
		"ARG ? 7 # (2 / 0)":       false,
		"ARG ? (1 / 0) # 7":       false,
		"0 && (ARG / 0)":          false,
		"1 || (ARG / 0)":          false,
	} {
		if !withSourceExpression(source, func(expr summaryExprRef) bool {
			if got := summaryExpressionFault(expr, []string{"ARG"}, nil, nil, value.EngineCommon); got != want {
				t.Errorf("%s: fault=%v want %v", source, got, want)
			}
			return true
		}) {
			t.Fatalf("could not parse %q", source)
		}
	}
}

func TestSummaryRANDBoundsDoNotRequirePurity(t *testing.T) {
	for _, expression := range []string{"RAND(2)", "RAND:2"} {
		f := SummaryFunction{Name: "F", Header: "@F", ReturnDirective: "#FUNCTION",
			CFG:         graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF " + expression}}},
			ClaimReturn: Interval(0, 1), ClaimMayReturn: true, ClaimPure: true,
		}
		claim := VerifySummaryClaims([]SummaryFunction{f}, nil)["F"]
		if claim.Fields&SummaryReturnValue == 0 || claim.Fields&SummaryPurity != 0 {
			t.Errorf("%s fields=%b", expression, claim.Fields)
		}
	}
}
