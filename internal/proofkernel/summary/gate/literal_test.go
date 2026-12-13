package gate

import "testing"

func TestLiteralReturnGateRejectsForgedValue(t *testing.T) {
	g := LiteralReturnGate{input: LiteralInput{Name: "GATE", Value: 2}}
	if _, ok := g.Value(); ok {
		t.Fatal("forged gate value was accepted")
	}
}
