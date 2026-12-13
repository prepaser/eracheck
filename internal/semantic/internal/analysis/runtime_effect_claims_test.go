package analysis

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRuntimeEffectsRetainNonAssignmentSourceClaims(t *testing.T) {
	result := analyzeSPCharacterSource(t, "", "@MAIN\n#DIM VALUE\nVALUE = 1\nSETVAR \"VALUE\", 1\nVARSETEX \"VALUE\", 1\n")
	var operations []model.RuntimeEffectOperation
	for _, effect := range result.RuntimeEffects {
		operations = append(operations, effect.Operation)
	}
	want := []model.RuntimeEffectOperation{
		model.RuntimeEffectNamedSetVar,
		model.RuntimeEffectNamedVarSetEx,
	}
	if len(operations) != len(want) {
		t.Fatalf("operations = %#v, want %#v; effects = %#v", operations, want, result.RuntimeEffects)
	}
	for index := range want {
		if operations[index] != want[index] {
			t.Fatalf("operation %d = %v, want %v", index, operations[index], want[index])
		}
	}
}

func TestRuntimeEffectClaimsKeepExactElementTargets(t *testing.T) {
	result := analyzeSPCharacterSource(t, "", "@MAIN\n#DIM VALUE, 2\nVALUE:1 = 1\nSETVAR \"VALUE:1\", 1\nSETVAR \"VALUE:I\", 1\n")
	if len(result.RuntimeEffects) != 2 {
		t.Fatalf("effects = %#v", result.RuntimeEffects)
	}
	if effect := result.RuntimeEffects[0]; effect.Target.Kind != model.ActualElement || effect.Target.Name != "VALUE" ||
		effect.Target.Suffix != ":1" || !effect.Target.Exact {
		t.Fatalf("exact target = %#v", effect.Target)
	}
	if effect := result.RuntimeEffects[1]; effect.Status != model.RuntimeEffectUnknown || effect.Target.Exact {
		t.Fatalf("dynamic target = %#v", effect)
	}
}
