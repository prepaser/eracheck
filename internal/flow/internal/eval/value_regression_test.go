package eval

import "testing"

// Preserves the direct transfer half of TestAbstractFlowTracksIncrement lost from the integration split.
func TestAbstractFlowTracksIncrementDirectTransfer(t *testing.T) {
	state := transferAbstract(parseStatement("USER_X ++"), abstractEnv{"USER_X": constant(0)})
	if value := state["USER_X"]; !value.IsConstant() || value.Min != 1 {
		t.Fatalf("increment state: %+v", state)
	}
}

// Preserves the exact abstractSign(0) assertion from TestSignZeroPropagatesExactDivisor.
func TestSignZeroPropagatesExactDivisorDirectAbstract(t *testing.T) {
	if got := abstractSign([]abstractValue{constant(0)}); got != constant(0) {
		t.Fatalf("SIGN(0) = %+v", got)
	}
}
