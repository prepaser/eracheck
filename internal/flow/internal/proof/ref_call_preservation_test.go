package proof

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestUncertifiedRefInvocationStillRequiresStatementVerification(t *testing.T) {
	node := cfgPrivateProofNode("VALUE=F(TABLE,0)")
	v := runtimeFactLineageVerifier{
		effects:     map[string]flowcall.Summary{"F": {ReturnRefs: []bool{true, false}}},
		invocations: map[flowir.Location][]flowcall.SummaryInvocation{node.Location(): {{Target: "F"}}},
	}
	if !v.StatementHasRefInvocation(node) {
		t.Fatal("uncertified REF call bypassed full statement verification")
	}
}
