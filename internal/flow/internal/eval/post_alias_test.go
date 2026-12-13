package eval

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestEnginePostDoesNotReuseStaleCharacterSelector(t *testing.T) {
	state := abstractEnv{"TARGET": constant(0), "$ARRAY:CFLAG:0": constant(2), "$ARRAY:CFLAG:0:0": constant(2), "$ARRAY:CFLAG:1:0": constant(7)}
	summary := flowcall.Summary{Effects: contracts.EffectEngine, UnknownWrites: flowcall.UnknownWriteEngine, GlobalElements: map[string]bool{"$ARRAY:CFLAG:0": true}, GlobalValues: map[string]abstractValue{"$ARRAY:CFLAG:0": constant(9)}, CertifiedPost: flowcall.PostValueCertification{Globals: map[string]bool{"$ARRAY:CFLAG:0": true}}, Certified: flowcall.SummaryCertifiedEffects | flowcall.SummaryCertifiedUnknownEffects | flowcall.SummaryCertifiedWrites | flowcall.SummaryCertifiedMutationFootprint}
	out := applyFunctionEffectForTest(state, summary)
	for _, name := range []string{"TARGET", "$ARRAY:CFLAG:0", "$ARRAY:CFLAG:0:0", "$ARRAY:CFLAG:1:0"} {
		if _, ok := out[name]; ok {
			t.Fatalf("stale implicit post survived unknown selector: %#v", out)
		}
	}
}

func applyFunctionEffectForTest(state abstractEnv, summary flowcall.Summary) abstractEnv {
	return transferAbstractEffect("CALL F", state, summary)
}

func transferAbstractEffect(source string, in abstractEnv, summary flowcall.Summary) abstractEnv {
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(source))
	return TransferAbstractIRWithAuthority(ir, in, map[string]flowcall.Summary{"F": summary}, []flowcall.SummaryInvocation{{Target: "F"}}, nil, false, false, nil)
}
