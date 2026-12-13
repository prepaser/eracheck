package integration

import (
	"strings"
	"testing"
)

const lateRiskRangeFixture = `@MAIN
#DIM ITEM_VALUES,60
#DIM USER_COUNT
FOR LOCAL,1,61
SIF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)
USER_COUNT = 1
NEXT
@ITEM_LABEL(ARG)
#FUNCTIONS
SELECTCASE ARG
CASE 60
RETURNF "item"
CASEELSE
RETURNF ""
ENDSELECT
`

func TestDeferredRangeReportsLaterGuardedOutOfBoundsAccess(t *testing.T) {
	source := lateRiskRangeFixture
	result, audit := analyzeAllAudits(t, source)
	assertNoUnexpectedErrors(t, result, "ERA164")
	if countDiagnostics(result.Diagnostics, "ERA164") != 1 {
		t.Fatalf("later guarded access was not reported: %+v", result.Diagnostics)
	}
	found := false
	for _, outcome := range audit.ProofOutcomes {
		if outcome.Code == "ERA164" && outcome.Status == "emitted" && outcome.Submitted {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing late-risk proof outcome: %+v", audit.ProofOutcomes)
	}
}

func TestDeferredRangeKeepsLateRiskUnknownForUnverifiedBody(t *testing.T) {
	source := strings.Replace(lateRiskRangeFixture, "USER_COUNT = 1", "PRINTL UNKNOWN()\nUSER_COUNT = 1", 1)
	result, audit := analyzeAllAudits(t, source)
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA164" {
			t.Fatalf("unverified late-risk body produced ERA164: %+v", result.Diagnostics)
		}
	}
	for _, outcome := range audit.ProofOutcomes {
		if outcome.Code == "ERA164" && outcome.Reason == "return-region-late-access-out-of-bounds" {
			t.Fatalf("unverified late-risk body was certified: %+v", outcome)
		}
	}
}
