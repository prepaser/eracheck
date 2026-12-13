package lineage

import "testing"

func TestDualKindCommandWritesCannotPreserveResults(t *testing.T) {
	for _, source := range []string{"GETTIME", "SAVENOS", "PRINTCPERLINE", `ENCODETOUNI "text"`, "VARSIZE LOCAL"} {
		for _, fact := range []string{"RESULT", "$ARRAY:RESULT:0"} {
			if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: source, Fact: fact}); result.Certified {
				t.Fatalf("%s incorrectly preserved %s", source, fact)
			}
		}
	}
	for _, source := range []string{"POWER LOCAL, 2, 3", "SAVENOS LOCAL", "PRINTCPERLINE LOCAL"} {
		if result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{Source: source, Fact: "LOCAL"}); result.Certified {
			t.Fatalf("%s incorrectly preserved its destination", source)
		}
	}
}
