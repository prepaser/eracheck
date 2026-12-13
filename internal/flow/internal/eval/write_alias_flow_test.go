package eval

import "testing"

func TestSourceCharacterKeysIncludeTarget(t *testing.T) {
	values := abstractEnv{
		abstractCharacterArrayMetadataPrefix: characterArrayMetadataValue(abstractEnv{"USER_VALUES": constant(1)}),
		"TARGET":                             constant(0),
	}
	state := MapTransferAccess(values, exactTestPolicy())
	for _, source := range []string{"USER_VALUES:0 = 2", "TARGET = 1", "USER_VALUES:0 = 3", "TARGET = 0"} {
		if !TransferAssignmentState(newStatementIR(location{}, parseStatement(source)), state) {
			t.Fatalf("assignment not handled: %s", source)
		}
	}
	operand := newOperandIR("USER_VALUES:0")
	if got := EvalAbstractReaderID(operand.Arena, operand.Expression, state); !got.IsConstant() || got.Min != 2 {
		t.Fatalf("target zero read = %#v, want 2", got)
	}
	delete(values, "TARGET")
	if got := EvalAbstractReaderID(operand.Arena, operand.Expression, state); got.Tracked() {
		t.Fatalf("unknown target acquired a value: %#v", got)
	}
}

func TestOrdinaryZeroAliasExpressionTransfer(t *testing.T) {
	state := abstractEnv{"DATA_VALUES": constant(0)}
	out := transferAbstract(parseStatement("RESULT = DATA_VALUES:0++"), state)
	if got := out["DATA_VALUES"]; !got.IsConstant() || got.Min != 1 {
		t.Fatalf("expression increment lost scalar alias: %#v", out)
	}
}

func TestUnchangedTargetPreservesImplicitCharacterFact(t *testing.T) {
	for _, source := range []string{"TARGET=0", "TARGET:0=0", "TARGET:0+=0"} {
		out := transferAbstract(parseStatement(source), abstractEnv{"TARGET": constant(0), "$ARRAY:CFLAG:0": constant(1)})
		if got := out["$ARRAY:CFLAG:0"]; !got.IsConstant() || got.Min != 1 {
			t.Fatalf("%s lost the unchanged selector's fact: %#v", source, out)
		}
	}
}

func TestExactOrdinaryNameDoesNotUseBuiltinCharacterAliases(t *testing.T) {
	for _, name := range []string{"DATA_VALUES", "ordinary"} {
		if CharacterArrayIdentityFact("$ARRAY:" + name + ":0") {
			t.Fatalf("ordinary exact name treated as character data: %s", name)
		}
	}
}
