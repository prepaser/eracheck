package integration

import (
	"strings"
	"testing"
)

func TestReturnGuardCompositionAndDisjointBody(t *testing.T) {
	for _, condition := range []string{
		`!(ITEM_LABEL(LOCAL) == "")`,
		`(ITEM_LABEL(LOCAL) == "item" || ITEM_LABEL(LOCAL) == "other")`,
		`!(ITEM_LABEL(LOCAL) == "" || ITEM_LABEL(LOCAL) == "other")`,
		`ITEM_LABEL(LOCAL) <> ""`,
	} {
		source := strings.Replace(itemRangeFixture, "#DIM ITEM_VALUES,60", "#DIM ITEM_VALUES,60\n#DIM DYNAMIC COUNT", 1)
		source = strings.Replace(source, `SIF ITEM_LABEL(LOCAL) != ""`, "PRINTL before\nIF "+condition, 1)
		source = strings.Replace(source, "LOCAL:3++", "PRINTL selected\nCOUNT=1\nCOUNT--\nENDIF\nPRINTL after", 1)
		result, audit := analyzeAllAudits(t, source)
		found := false
		for _, outcome := range audit.ProofOutcomes {
			found = found || outcome.Reason == "certified-access-in-bounds"
		}
		if !found || countDiagnostics(result.Diagnostics, "ERA164") != 0 {
			t.Fatalf("guard %s: %+v", condition, audit.ProofOutcomes)
		}
	}
}

func TestIntegerReturnGuardCertifiesSafeAccess(t *testing.T) {
	for _, predicate := range []string{"ITEM_LABEL(LOCAL) > 0", "0 < ITEM_LABEL(LOCAL)", "!(ITEM_LABEL(LOCAL) <= 0)", "ITEM_LABEL(LOCAL) >= 1 && ITEM_LABEL(LOCAL) < 2", "ITEM_LABEL(LOCAL + 1) >= (4/2-1)", "ITEM_LABEL(LOCAL - 1) > 1-1", "ITEM_LABEL(1+LOCAL) > 0 && ITEM_LABEL(LOCAL+1) < 2"} {
		source := strings.NewReplacer("#FUNCTIONS", "#FUNCTION", `RETURNF "item"`, "RETURNF 1", `RETURNF ""`, "RETURNF 0").Replace(itemRangeFixture)
		source = strings.Replace(source, `ITEM_LABEL(LOCAL) != ""`, "("+predicate+")", 1)
		result, audit := analyzeAllAudits(t, source)
		found := false
		for _, outcome := range audit.ProofOutcomes {
			found = found || outcome.Reason == "certified-access-in-bounds"
		}
		if !found || countDiagnostics(result.Diagnostics, "ERA164") != 0 {
			t.Fatalf("%s did not certify safe access: %+v", predicate, audit.ProofOutcomes)
		}
	}
}
