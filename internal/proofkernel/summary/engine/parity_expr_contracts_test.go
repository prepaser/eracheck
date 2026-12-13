package engine

import "testing"

func TestSummaryReadFamiliesAreNotArgumentOnly(t *testing.T) {
	for _, name := range []string{"HTML_STRINGLEN", "HTML_STRINGLINES", "GETDISPLAYLINE", "HTML_SUBSTRING", "RAND", "STRFORM", "UNKNOWN"} {
		if summaryPureBuiltin(name) {
			t.Fatalf("state/source dependent or unaudited method admitted: %s", name)
		}
	}
	if !summaryPureBuiltin("ABS") {
		t.Fatal("audited argument-only method rejected")
	}
}

func TestHTMLSubstringIsNotAReadOnlySummaryBuiltin(t *testing.T) {
	contract, ok := verifierMethodMetadata("HTML_SUBSTRING")
	if !ok {
		t.Fatal("HTML_SUBSTRING verifier contract missing")
	}
	if contract.Effect != "engine" || contract.Transfer != "results-write" || contract.Disposition != "modeled" {
		t.Fatalf("HTML_SUBSTRING contract = %+v", contract)
	}
	if summaryPureBuiltin("HTML_SUBSTRING") {
		t.Fatal("HTML_SUBSTRING retained read-only summary eligibility")
	}
}
