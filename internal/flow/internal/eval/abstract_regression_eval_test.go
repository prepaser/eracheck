package eval

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestAbstractIncrementDropsUnsupportedAndOverflowingValues(t *testing.T) {
	for name, value := range map[string]flowvalue.Value{
		"string":   flowvalue.StringConstant("text"),
		"overflow": flowvalue.Constant(flowir.IntMax()),
	} {
		state := transferAbstractIR(flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("X ++")), flowvalue.Env{"X": value}, nil, nil, nil, false)
		if got := state["X"]; got.Tracked() {
			t.Fatalf("%s increment retained %+v", name, got)
		}
	}
}

func TestArrayCopyDynamicDestinationInvalidatesResolvedArray(t *testing.T) {
	state := flowvalue.Env{
		"DEST":           flowvalue.StringConstant("DST"),
		"DST":            flowvalue.Constant(7),
		"OTHER":          flowvalue.Constant(2),
		"$ARRAY:DST:0":   flowvalue.Constant(7),
		"$ARRAY:OTHER:0": flowvalue.Constant(9),
	}
	out := transferAbstractIR(flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(`ARRAYCOPY "SRC", DEST`)), state, nil, nil, nil, false)
	if _, ok := out["$ARRAY:DST:0"]; ok {
		t.Fatalf("resolved destination fact survived: %#v", out)
	}
	if _, ok := out["DST"]; ok {
		t.Fatalf("resolved destination scalar alias survived: %#v", out)
	}
	if value := out["DEST"]; value.Kind != flowvalue.StringValue || value.Text != "DST" {
		t.Fatalf("destination holder changed: %#v", value)
	}
	if value := out["OTHER"]; !value.IsConstant() || value.Min != 2 {
		t.Fatalf("unrelated scalar changed: %#v", value)
	}
	if value := out["$ARRAY:OTHER:0"]; !value.IsConstant() || value.Min != 9 {
		t.Fatalf("unrelated array changed: %#v", value)
	}
}

func TestArrayCopyQuotedDestinationDropsRankOneScalarAlias(t *testing.T) {
	state := flowvalue.Env{
		"USER_A":         flowvalue.Constant(0),
		"$ARRAY:OTHER:0": flowvalue.Constant(9),
	}
	out := transferAbstractIR(flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(`ARRAYCOPY "USER_B", "USER_A"`)), state, nil, nil, nil, false)
	if _, ok := out["USER_A"]; ok {
		t.Fatalf("quoted rank-one destination retained its bare alias: %#v", out)
	}
	if value := out["$ARRAY:OTHER:0"]; !value.IsConstant() || value.Min != 9 {
		t.Fatalf("unrelated array changed: %#v", value)
	}
}

func TestArrayCopyNamedDestinationInvalidatesReferenceAliases(t *testing.T) {
	for _, dest := range []string{"USER_A", "USER_REF"} {
		state := flowvalue.Env{
			"$CONTEXT:HAS_REF":      flowvalue.Constant(1),
			"$CONTEXT:REF:USER_REF": flowvalue.Constant(1),
			"$ARRAY:USER_REF:1":     flowvalue.Constant(3),
			"$ARRAY:USER_A:1":       flowvalue.Constant(4),
		}
		out := transferAbstractIR(flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(`ARRAYCOPY "SRC", "`+dest+`"`)), state, nil, nil, nil, false)
		for _, name := range []string{"$ARRAY:USER_REF:1", "$ARRAY:USER_A:1"} {
			if _, ok := out[name]; ok {
				t.Errorf("destination %s retained alias %s", dest, name)
			}
		}
	}
}

func TestArrayCopyUnknownDestinationInvalidatesMutableFacts(t *testing.T) {
	state := flowvalue.Env{
		"VALUE":          flowvalue.Constant(2),
		"$ARRAY:DST:0":   flowvalue.Constant(7),
		"$ARRAY:OTHER:0": flowvalue.Constant(9),
	}
	out := transferAbstractIR(flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(`ARRAYCOPY "SRC", DEST`)), state, nil, nil, nil, false)
	for name, value := range out {
		if value.Tracked() && name != flowvalue.AbstractFactsKey {
			t.Fatalf("unknown destination retained mutable fact %s=%#v", name, value)
		}
	}
}

func TestArrayCopyInvalidDestinationDoesNotMutateFacts(t *testing.T) {
	state := flowvalue.Env{
		"DEST":         flowvalue.Constant(1),
		"$ARRAY:DST:0": flowvalue.Constant(7),
	}
	out := transferAbstractIR(flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(`ARRAYCOPY "SRC", DEST`)), state, nil, nil, nil, false)
	if value := out["$ARRAY:DST:0"]; !value.IsConstant() || value.Min != 7 {
		t.Fatalf("invalid destination changed array fact: %#v", out)
	}
}

func TestSwapReadsZeroElementAlias(t *testing.T) {
	state := abstractEnv{"USER_A": constant(0), "USER_B": constant(1)}
	out := transferAbstract(parseStatement("SWAP USER_A:0, USER_B"), state)
	for name, want := range map[string]int{"USER_A": 1, "USER_B": 0, "$ARRAY:USER_A:0": 1} {
		got := out[name]
		if !got.IsConstant() || got.Min != want {
			t.Fatalf("%s = %#v, want %d", name, got, want)
		}
	}
}
