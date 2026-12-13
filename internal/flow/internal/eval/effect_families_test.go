package eval

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestCopyAndSwapCharaAreCharacterMutations(t *testing.T) {
	for _, command := range []string{"COPYCHARA", "SWAPCHARA"} {
		if !MutatesCharacterState(command) {
			t.Errorf("%s was not classified as a character mutation", command)
		}
	}
}

func TestCategoryUnknownEffectInvalidatesOnlyItsState(t *testing.T) {
	summary := flowcall.Summary{UnknownEffects: contracts.EffectMap, Certified: flowcall.SummaryCertifiedEffects | flowcall.SummaryCertifiedUnknownEffects | flowcall.SummaryCertifiedWrites | flowcall.SummaryCertifiedMutationFootprint}
	in := abstractEnv{"X": constant(1), testMapStateFact: constant(0), testDataTableStateFact: constant(1)}
	out := transferAbstractWithEffects(parseStatement("CALL F"), in, map[string]flowcall.Summary{"F": summary}, []flowcall.SummaryInvocation{{Target: "F"}})
	if !out["X"].IsConstant() || !out[testDataTableStateFact].IsConstant() {
		t.Fatalf("unrelated facts were discarded: %#v", out)
	}
	if _, ok := out[testMapStateFact]; ok {
		t.Fatalf("unknown MAP effect retained MAP state: %#v", out)
	}
}

func TestBuiltinResourceEffectsAreSeparatedByFamily(t *testing.T) {
	tests := map[string]struct {
		family contracts.BuiltinResourceFamily
	}{
		"MAP_CREATE":    {contracts.BuiltinResourceMap},
		"XML_DOCUMENT":  {contracts.BuiltinResourceXML},
		"DT_CREATE":     {contracts.BuiltinResourceDataTable},
		"GCREATE":       {contracts.BuiltinResourceGraphics},
		"SPRITEDISPOSE": {contracts.BuiltinResourceSprite},
	}
	for name, want := range tests {
		spec, ok := flowir.LookupBuiltinSpec(name)
		if !ok || spec.ResourceFamily != want.family || spec.Effect != contracts.BuiltinResourceWrite {
			t.Fatalf("%s effect = %#v, %v; want family %v", name, spec, ok, want.family)
		}
	}
}
