package integration

import (
	"strings"
	"testing"
)

const itemRangeFixture = `@MAIN
#DIM ITEM_VALUES,60
FOR LOCAL,1,61
SIF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)
LOCAL:3++
NEXT
@ITEM_LABEL(ARG)
#FUNCTIONS
SELECTCASE ARG
CASE 1 TO 32
RETURNF "item"
CASEELSE
RETURNF ""
ENDSELECT
`

func TestDeferredRangeCertifiesItemSafe(t *testing.T) {
	result, audit := analyzeAllAudits(t, itemRangeFixture)
	if countDiagnostics(result.Diagnostics, "ERA164") != 0 {
		t.Fatalf("safe read warned: %+v", result.Diagnostics)
	}
	found := false
	for _, outcome := range audit.ProofOutcomes {
		if outcome.Code == "ERA164" && outcome.Reason == "certified-access-in-bounds" && !outcome.Submitted {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing source-certified safety outcome: %+v", audit.ProofOutcomes)
	}
	for _, summary := range audit.ProofOutcomeSummary {
		if !summary.Reconciled {
			t.Fatalf("unreconciled outcomes: %+v", summary)
		}
	}
}

func TestDeferredRangePrivateCounterAndDisjointIncrement(t *testing.T) {
	for _, destination := range []string{"LOCAL:3", "USER_COUNT", "USER_I"} {
		source := strings.Replace(itemRangeFixture, "#DIM ITEM_VALUES,60", "#DIM ITEM_VALUES,60\n#DIM DYNAMIC USER_I\n#DIM USER_COUNT", 1)
		source = strings.Replace(source, "FOR LOCAL,", "FOR USER_I,", 1)
		source = strings.ReplaceAll(source, "(LOCAL)", "(USER_I)")
		source = strings.Replace(source, "LOCAL:3++", destination+"++", 1)
		result, audit := analyzeAllAudits(t, source)
		assertNoUnexpectedErrors(t, result)
		certified := false
		for _, outcome := range audit.ProofOutcomes {
			certified = certified || outcome.Reason == "certified-access-in-bounds"
		}
		if certified != (destination != "USER_I") {
			t.Fatalf("destination %s: %+v", destination, audit.ProofOutcomes)
		}
	}
}

func TestDeferredRangeRefCounterCannotAliasDisjointIncrement(t *testing.T) {
	source := strings.Replace(itemRangeFixture, "@MAIN\n#DIM ITEM_VALUES,60", "@MAIN\nCALL WORK,USER_COUNT\nRETURN\n@WORK(USER_INDEX)\n#DIM REF USER_INDEX,0\n#DIM ITEM_VALUES,60", 1)
	source = strings.Replace(source, "LOCAL:3++", "USER_COUNT++", 1)
	source = strings.ReplaceAll(source, "LOCAL", "USER_INDEX")
	root := t.TempDir()
	result, audit := analyzeAuditFiles(t, root, map[string][]byte{testMainFile: []byte(source), "globals.erh": []byte("#DIM USER_COUNT,1\n")})
	assertNoUnexpectedErrors(t, result)
	for _, outcome := range audit.ProofOutcomes {
		if outcome.Code != "ERA164" {
			continue
		}
		if outcome.Reason == "certified-access-in-bounds" {
			t.Fatal("REF counter may alias the increment target")
		}
	}
	control := strings.NewReplacer("CALL WORK,USER_COUNT", "CALL WORK", "@WORK(USER_INDEX)", "@WORK", "#DIM REF USER_INDEX,0", "#DIM DYNAMIC USER_INDEX\n#DIM USER_COUNT").Replace(source)
	controlResult, controlAudit := analyzeAllAudits(t, control)
	assertNoUnexpectedErrors(t, controlResult)
	found := false
	for _, outcome := range controlAudit.ProofOutcomes {
		found = found || outcome.Code == "ERA164" && outcome.Reason == "certified-access-in-bounds"
	}
	if !found {
		t.Fatalf("valid non-REF control was not certified: %+v", controlAudit.ProofOutcomes)
	}
}

func TestDeferredRangeEquivalentIfAndOffset(t *testing.T) {
	for _, offset := range []string{"+ 1", "- 2", "+ 60"} {
		source := strings.Replace(itemRangeFixture, "SIF ", "IF ", 1)
		if offset == "- 2" {
			source = strings.Replace(source, "CASE 1 TO 32", "CASE 2 TO 32", 1)
		}
		source = strings.Replace(source, "LOCAL:3++", "LOCAL:3++\nENDIF", 1)
		source = strings.Replace(source, "ITEM_VALUES:(LOCAL)", "ITEM_VALUES:(LOCAL "+offset+")", 1)
		result, audit := analyzeAllAudits(t, source)
		certified := false
		for _, outcome := range audit.ProofOutcomes {
			certified = certified || outcome.Reason == "certified-access-in-bounds"
		}
		if certified != (offset != "+ 60") {
			t.Fatalf("offset %s: %+v", offset, audit.ProofOutcomes)
		}
		want := 0
		if offset == "+ 60" {
			want = 1
		}
		if got := countDiagnostics(result.Diagnostics, "ERA164"); got != want {
			t.Fatalf("offset %s: unexpected range diagnostics: %+v", offset, result.Diagnostics)
		}
	}
}

func TestDeferredRangeDoesNotCertifyAmbiguousOrUnsafeLoop(t *testing.T) {
	for _, test := range []struct{ old, new string }{
		{"CASE 1 TO 32", "CASE 1 TO 60"},
		{"LOCAL:3++", "LOCAL:0++"},
		{"LOCAL:3++", "LOCAL:OTHER++"},
		{"LOCAL:3++", "LOCAL:3++\n$ENTRY"},
		{"#FUNCTIONS", "#FUNCTIONS\nRESULT = GETTIME()"},
		{"@ITEM_LABEL(ARG)\n#FUNCTIONS\nSELECTCASE ARG", "@ITEM_LABEL(USER_REF)\n#FUNCTIONS\n#DIM REF USER_REF,0\nSELECTCASE USER_REF"},
		{"NEXT", "NEXT\n@ITEM_LABEL(ARG)\n#FUNCTIONS\nRETURNF \"unknown\""},
	} {
		result, audit := analyzeAllAudits(t, strings.Replace(itemRangeFixture, test.old, test.new, 1))
		assertNoUnexpectedErrors(t, result)
		found := false
		for _, outcome := range audit.ProofOutcomes {
			if outcome.Code == "ERA164" {
				found = true
			}
			if outcome.Reason == "certified-access-in-bounds" {
				t.Fatalf("unsafe variant certified: %s", test.new)
			}
		}
		if !found {
			t.Fatalf("missing range outcome for %s: %+v", test.new, audit.ProofOutcomes)
		}
	}
}
