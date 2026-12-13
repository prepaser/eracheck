package cfg

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestCharacterArrayMetadataIsSharedAcrossCFGStates(t *testing.T) {
	metadata := flowvalue.Constant(1)
	metadata.Metadata = &flowvalue.AbstractValueMetadata{Facts: flowvalue.Env{"VALUES": flowvalue.Constant(1)}}
	initial := ReferencedAbstractFacts(nil, flowvalue.Env{
		flowvalue.AbstractCharacterArrayMetadataPrefix: metadata,
		"$ARRAY:VALUES:0:1":                            flowvalue.Constant(3),
		"$ARRAY:PLAIN:0":                               flowvalue.Constant(4),
	}, nil)
	if _, copied := initial["$CHARADATA:VALUES"]; copied {
		t.Fatal("character metadata remained in mutable state")
	}
	next := flowvalue.CloneEnv(initial)
	if next[flowvalue.AbstractFactsKey] != initial[flowvalue.AbstractFactsKey] {
		t.Fatal("clone did not share character metadata")
	}
	summary := flowcall.Summary{Effects: contracts.EffectCharacter, Certified: flowcall.SummaryCertifiedEffects | flowcall.SummaryCertifiedUnknownEffects | flowcall.SummaryCertifiedWrites | flowcall.SummaryCertifiedMutationFootprint}
	floweval.ApplyFunctionEffectStateForIR(flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("CALL F")), floweval.MapStateView{Values: next}, summary, flowcall.SummaryInvocation{Target: "F"}, true)
	if _, kept := next["$ARRAY:VALUES:0:1"]; kept {
		t.Fatal("shared metadata did not invalidate the character element")
	}
	if next["$ARRAY:PLAIN:0"] != flowvalue.Constant(4) || initial["$ARRAY:VALUES:0:1"] != flowvalue.Constant(3) {
		t.Fatal("invalidation changed an unrelated array or predecessor state")
	}
	marker, ok := flowvalue.AbstractLookup(next, flowvalue.AbstractCharacterArrayMetadataPrefix)
	if !ok || marker.Metadata == nil {
		t.Fatal("invalidation removed shared character metadata")
	}
	if _, present := marker.Metadata.Facts["VALUES"]; !present {
		t.Fatal("invalidation removed shared character metadata")
	}
}
