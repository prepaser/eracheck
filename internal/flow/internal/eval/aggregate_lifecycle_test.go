package eval

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
)

func TestCharacterEffectInvalidatesOnlyDeclaredCharacterArrays(t *testing.T) {
	state := abstractEnv{
		"$CHARADATA:VALUES": constant(1),
		"$ARRAY:VALUES:0:1": constant(3),
		"$ARRAY:PLAIN:0":    constant(4),
	}
	clearEffectState(state, contracts.EffectCharacter)
	if _, ok := state["$ARRAY:VALUES:0:1"]; ok {
		t.Fatal("CHARADATA element survived character invalidation")
	}
	if value := state["$ARRAY:PLAIN:0"]; value != constant(4) {
		t.Fatalf("ordinary array fact = %#v, want preserved exact value", value)
	}
	if state["$CHARADATA:VALUES"] != constant(1) {
		t.Fatal("immutable CHARADATA marker was lost")
	}
}

func TestCharacterEffectInvalidatesSymbolicDimensionDeclaration(t *testing.T) {
	state := abstractEnv{"$CHARADATA:SYMBOLIC": constant(1), "$ARRAY:SYMBOLIC:0:1": constant(3), "$ARRAY:PLAIN:0": constant(4)}
	clearEffectState(state, contracts.EffectCharacter)
	if _, ok := state["$ARRAY:SYMBOLIC:0:1"]; ok {
		t.Fatal("symbolic-dimension CHARADATA element survived character invalidation")
	}
	if value := state["$ARRAY:PLAIN:0"]; !value.IsConstant() || value.Min != 4 {
		t.Fatalf("ordinary array fact = %#v", value)
	}
}
