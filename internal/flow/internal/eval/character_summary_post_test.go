package eval

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestCharacterCountPostRejectsMultipleTargets(t *testing.T) {
	count := constant(1)
	summary := flowcall.Summary{Effects: contracts.EffectCharacter, MayReturn: true, CharacterCount: &count, Certified: flowcall.SummaryCertifiedEffects | flowcall.SummaryCertifiedUnknownEffects | flowcall.SummaryCertifiedWrites | flowcall.SummaryCertifiedMutationFootprint | flowcall.SummaryCertifiedControl | flowcall.SummaryCertifiedCharacterCount}
	out := abstractEnv{"CHARANUM": constant(0)}
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("CALL TARGET"))
	effects := map[string]flowcall.Summary{"FIRST": summary, "SECOND": summary}
	invocations := []flowcall.SummaryInvocation{{Target: "FIRST"}, {Target: "SECOND"}}
	result := TransferAbstractIRWithAuthority(ir, out, effects, invocations, nil, false, false, nil)
	if _, ok := result["CHARANUM"]; ok {
		t.Fatalf("multiple targets restored CHARANUM: %#v", result)
	}
}
