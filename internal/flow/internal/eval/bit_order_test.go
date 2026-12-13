package eval

import "testing"

func TestBitCommandsReadUpdatedDestination(t *testing.T) {
	for _, tc := range []struct {
		command string
		initial int
		want    int
	}{
		{"SETBIT X, 0, X", 0, 3},
		{"CLEARBIT X, 0, X", 3, 2},
		{"INVERTBIT X, 0, X", 0, 3},
	} {
		out := transferAbstract(parseStatement(tc.command), abstractEnv{"X": constant(tc.initial)})
		if got := out["X"]; !got.IsConstant() || got.Min != tc.want {
			t.Errorf("%s = %v, want %d", tc.command, got, tc.want)
		}
	}
}

func TestBitCommandsEvaluateEachBitBeforeDestination(t *testing.T) {
	state := abstractEnv{
		"USER_I":          constant(0),
		"$ARRAY:USER_A:0": constant(0),
		"$ARRAY:USER_A:1": constant(0),
		"$ARRAY:USER_A:2": constant(0),
	}
	out := transferAbstract(parseStatement("SETBIT USER_A:USER_I, ++USER_I, ++USER_I"), state)
	for name, want := range map[string]int{
		"USER_I": 2, "$ARRAY:USER_A:0": 0, "$ARRAY:USER_A:1": 2, "$ARRAY:USER_A:2": 4,
	} {
		if value := out[name]; !value.IsConstant() || value.Min != want {
			t.Errorf("%s = %#v, want %d", name, value, want)
		}
	}
}

func TestReferenceWriteCanChangeCharacterSelector(t *testing.T) {
	state := abstractEnv{
		"$CONTEXT:HAS_REF":      constant(1),
		"$CONTEXT:REF:USER_REF": constant(1),
		"USER_REF":              constant(0),
		"TARGET":                constant(0),
		"$ARRAY:CFLAG:0":        constant(1),
		"$ARRAY:CFLAG:0:0":      constant(1),
	}
	out := transferAbstract(parseStatement("SETBIT USER_REF,0"), state)
	if _, ok := out["$ARRAY:CFLAG:0"]; ok {
		t.Fatalf("reference write retained implicit character selector: %#v", out)
	}
	if value := out["$ARRAY:CFLAG:0:0"]; !value.IsConstant() || value.Min != 1 {
		t.Fatalf("reference write changed explicit character element: %#v", out)
	}
}
