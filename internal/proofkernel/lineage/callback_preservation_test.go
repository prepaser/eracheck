package lineage

import "testing"

func TestCALLEVENTDoesNotPreserveEngineFacts(t *testing.T) {
	result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
		Source: "CALLEVENT EVENTSHOP",
		Fact:   "VALUE",
	})
	if result.Certified || result.Failure != RuntimeFactLineageEffectOverlap {
		t.Fatalf("CALLEVENT preservation = %#v", result)
	}
}
