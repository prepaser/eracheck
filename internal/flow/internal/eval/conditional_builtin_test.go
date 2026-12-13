package eval

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestConditionalBuiltinSkipsResourceMutation(t *testing.T) {
	key, ok := ResourceStateKeyValueForProfile(contracts.BuiltinResourceMap, stringConstant("m"), pkvalue.EngineEmueraEM)
	if !ok {
		t.Fatal("missing map state key")
	}
	for _, source := range []string{`ALLSAMES(1, 2, MAP_RELEASE("m"))`, `ENCODETOUNI("", MAP_RELEASE("m"))`} {
		t.Run(source, func(t *testing.T) {
			operand := newOperandIR(source)
			state := abstractEnv{key: constant(1), abstractEmueraEMProfileFact: constant(1)}
			evalAbstractMutableID(operand.Arena, operand.Expression, MapStateView{Values: state})
			if got := state[key]; !got.IsConstant() || got.Min != 1 {
				t.Fatalf("skipped disposal changed map state: %+v", got)
			}
		})
	}
}

func TestConditionalBuiltinMutationOnlyFollowsReachedArguments(t *testing.T) {
	for _, test := range []struct {
		source string
		want   int
	}{
		{`ENCODETOUNI("", ++X)`, 0},
		{`ENCODETOUNI("x", ++X)`, 1},
		{`ALLSAMES(0, ++X, ++X)`, 1},
		{`ALLSAMES(1, ++X, ++X)`, 2},
		{`ALLSAMES(ALLSAMES(1, ++X), 1, ++X)`, 2},
	} {
		t.Run(test.source, func(t *testing.T) {
			operand := newOperandIR(test.source)
			state := abstractEnv{"X": constant(0), abstractEmueraEMProfileFact: constant(1)}
			evalAbstractMutationID(operand.Arena, operand.Expression, MapStateView{Values: state})
			if got := state["X"]; !got.IsConstant() || got.Min != test.want {
				t.Fatalf("X = %+v, want %d", got, test.want)
			}
		})
	}
}
