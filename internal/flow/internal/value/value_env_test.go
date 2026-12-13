package value

import "testing"

func TestAbstractFactsAreSharedAcrossCloneAndJoin(t *testing.T) {
	facts := Env{
		"$FUNC:F":  Constant(1),
		"$SUMMARY": StringConstant("ARG"),
	}
	base := WithAbstractFacts(Env{"VALUE": Constant(2)}, facts)
	left, right := CloneEnv(base), CloneEnv(base)
	left["VALUE"], right["VALUE"] = Constant(3), Constant(4)
	joined := JoinEnv(left, right)

	if len(left) != 2 || len(right) != 2 {
		t.Fatalf("facts were copied into mutable states: left=%d right=%d", len(left), len(right))
	}
	if got, ok := AbstractLookup(joined, "$FUNC:F"); !ok || got != Constant(1) {
		t.Fatalf("joined fact = %#v, %t", got, ok)
	}
	if AbstractFacts(joined) == nil || joined[AbstractFactsKey].Metadata != base[AbstractFactsKey].Metadata {
		t.Fatalf("invalid shared fact table: %#v", AbstractFacts(joined))
	}
}

func TestAbstractMutableValueOverridesFact(t *testing.T) {
	values := WithAbstractFacts(
		Env{"GETDOINGFUNCTION": StringConstant("LOCAL")},
		Env{"GETDOINGFUNCTION": StringConstant("SHARED")},
	)
	got, ok := AbstractLookup(values, "GETDOINGFUNCTION")
	if !ok || got.Text != "LOCAL" {
		t.Fatalf("lookup = %#v, %t", got, ok)
	}
}
