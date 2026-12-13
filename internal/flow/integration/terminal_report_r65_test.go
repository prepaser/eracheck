package integration

import "testing"

func TestContextualTerminalReportDeduplicatesCalleeFailure(t *testing.T) {
	result, audit := analyzeAuditFiles(t, t.TempDir(), map[string][]byte{
		".eracheckrc": []byte("engine=emuera-em\nworld=closed\n"),
		testMainFile: []byte(`@MAIN
#DIM USER_A
#DIM USER_R
#DIM USER_Z
SKIPDISP 0
USER_A=0
CALL USER_F
USER_Z=0
PRINTV 1/USER_Z
RETURN
@USER_F
#DIM USER_N
#DIM USER_R
PRINTL test
USER_N=0
USER_R=1/USER_N
RETURN
`),
	})
	if hasDiagnostic(result, "ERA146", 7) || hasDiagnostic(result, "ERA146", 9) || !hasDiagnostic(result, "ERA146", 16) {
		t.Fatalf("diagnostics = %+v", result.Diagnostics)
	}
	for _, outcome := range audit.ProofOutcomes {
		if outcome.Line != 7 || outcome.Code != "ERA146" || outcome.Submitted || outcome.Stage != "dedupe" || outcome.Status != "suppressed" {
			continue
		}
		for _, summary := range audit.ProofOutcomeSummary {
			if summary.Kind == outcome.Kind && summary.Reconciled {
				return
			}
		}
		t.Fatalf("outcome was not reconciled: %+v", audit.ProofOutcomeSummary)
	}
	t.Fatalf("missing duplicate suppression: %+v", audit.ProofOutcomes)
}
