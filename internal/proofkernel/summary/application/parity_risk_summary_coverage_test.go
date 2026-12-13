package application

import (
	"testing"

	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestRiskCoverageSummaryApplicationInputAndCapabilityGuards(t *testing.T) {
	literal := literalApplicationFixture("LITERAL", 7)
	certificate := expr.ExprCertificate{NamePolicy: policy.NamePolicy{}, Summaries: summaryApplicationFacts{"LITERAL": literal}}
	if value, ok := applyCertifiedSummaryForTest(certificate, "LITERAL", nil, nil); !ok || value != value2.Constant(7) {
		t.Fatalf("literal summary = %#v/%v", value, ok)
	}
	for name, active := range map[string]map[string]bool{
		"active":  {"LITERAL": true},
		"missing": nil,
	} {
		candidate := certificate
		if name == "missing" {
			candidate.Summaries = nil
		}
		if value, ok := applyCertifiedSummaryForTest(candidate, "LITERAL", nil, active); ok || value != value2.Unknown() {
			t.Fatalf("guard %s = %#v/%v", name, value, ok)
		}
	}
	parameterized := parameterizedApplicationFixture("PARAM")
	certificate.Summaries = summaryApplicationFacts{"PARAM": parameterized}
	if value, ok := applyCertifiedSummaryForTest(certificate, "PARAM", []summaryApplicationArgument{{value: value2.Constant(4)}}, map[string]bool{}); !ok || value != value2.Constant(4) {
		t.Fatalf("parameterized summary = %#v/%v", value, ok)
	}
	for name, actuals := range map[string][]summaryApplicationArgument{
		"wrong type": {{value: value2.String("x")}},
		"too many":   {{value: value2.Constant(1)}, {value: value2.Constant(2)}},
	} {
		if value, ok := applyCertifiedSummaryForTest(certificate, "PARAM", actuals, map[string]bool{}); ok || value != value2.Unknown() {
			t.Fatalf("invalid parameter %s = %#v/%v", name, value, ok)
		}
	}
}

func applyCertifiedSummaryForTest(certificate expr.ExprCertificate, name string, actuals []summaryApplicationArgument, active map[string]bool) (value2.Value, bool) {
	var summaries SummaryApplicationReader
	if certificate.Summaries != nil {
		summaries, _ = certificate.Summaries.(SummaryApplicationReader)
	}
	context := &summaryApplicationContext{SummaryApplicationContext: SummaryApplicationContext{Certificate: certificate, Summaries: summaries}, facts: map[string]bool{}}
	return applyCertifiedSummary(context, name, actuals, active)
}
