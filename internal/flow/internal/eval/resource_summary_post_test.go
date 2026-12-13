package eval

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

const testMapItemsState = "$STATE:MAP:items"

func TestCertifiedResourceSummaryPostRestoresAfterEffectInvalidation(t *testing.T) {
	state := abstractEnv{testMapItemsState: constant(0)}
	summary := flowcall.Summary{Effects: contracts.EffectMap, Certified: flowcall.SummaryCertifiedEffects | flowcall.SummaryCertifiedUnknownEffects | flowcall.SummaryCertifiedWrites | flowcall.SummaryCertifiedMutationFootprint | flowcall.SummaryCertifiedResourcePost, ResourceValues: map[string]abstractValue{testMapItemsState: constant(1)}, CertifiedPost: flowcall.PostValueCertification{Resources: map[string]bool{testMapItemsState: true}}}
	ApplyFunctionEffectStateForIR(flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("CALL MAKE")), MapStateView{Values: state}, summary, flowcall.SummaryInvocation{}, true)
	if got := state[testMapItemsState]; !got.IsConstant() || got.Min != 1 {
		t.Fatalf("resource summary post = %#v, want constant 1", got)
	}
}

func TestUncertifiedResourceSummaryPostDoesNotSurviveEffectInvalidation(t *testing.T) {
	state := abstractEnv{testMapItemsState: constant(0)}
	summary := flowcall.Summary{Effects: contracts.EffectMap, Certified: flowcall.SummaryCertifiedEffects | flowcall.SummaryCertifiedUnknownEffects | flowcall.SummaryCertifiedWrites | flowcall.SummaryCertifiedMutationFootprint, ResourceValues: map[string]abstractValue{testMapItemsState: constant(1)}}
	ApplyFunctionEffectStateForIR(flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("CALL MAKE")), MapStateView{Values: state}, summary, flowcall.SummaryInvocation{}, true)
	if _, ok := state[testMapItemsState]; ok {
		t.Fatalf("uncertified resource summary post survived: %#v", state)
	}
}
