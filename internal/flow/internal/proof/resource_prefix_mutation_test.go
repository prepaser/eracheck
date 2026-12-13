package proof

import (
	"testing"

	contracts "github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestGraphicsRuntimeResourcePrefixTracksEarlierActualEffects(t *testing.T) {
	state := floweval.MapStateView{Values: flowvalue.Env{
		"$STATE:GRAPHICS:0": flowvalue.Constant(1), "$STATE:XML:1": flowvalue.Constant(1), "$FUNC:USER_ID": flowvalue.Constant(0),
	}}
	cases := []struct {
		name, builtin string
		args          []string
		effects       map[string]flowcall.Summary
		want          bool
	}{
		{"graphics source release", "GSETFONT", []string{`GDISPOSE(0) * 0`, `"Arial"`}, nil, true},
		{"xml source release", "XML_GET", []string{`XML_RELEASE(1)`, `"["`}, nil, true},
		{"xml selector release", "XML_ADDNODE", []string{"1", `"/"`, `"<x/>"`, `XML_RELEASE(1)`}, nil, true},
		{"summarized graphics release", "GSETFONT", []string{`RELEASE_AND_ZERO()`, `"Arial"`}, map[string]flowcall.Summary{"RELEASE_AND_ZERO": {Effects: contracts.EffectGraphics, ResourceValues: map[string]flowvalue.Value{"$STATE:GRAPHICS:0": flowvalue.Constant(0)}}}, true},
		{"pure ID callback", "GSETFONT", []string{`USER_ID()`, `"Arial"`}, map[string]flowcall.Summary{"USER_ID": {}}, false},
		{"unknown ID callback", "GSETFONT", []string{`USER_ID()`, `"Arial"`}, nil, true},
		{"late font callback", "GSETFONT", []string{"0", `USER_FONT()`}, map[string]flowcall.Summary{"USER_FONT": {Effects: contracts.EffectGraphics}}, false},
		{"nested release through unrelated operation", "GSETFONT", []string{`GDISPOSE(GDISPOSE(0) + 1)`, `"Arial"`}, nil, true},
		{"short circuit", "GSETFONT", []string{`0 && GDISPOSE(0)`, `"Arial"`}, nil, false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			operands := make([]flowir.OperandIR, len(test.args))
			args := make([]flowvalue.Value, len(test.args))
			for index, source := range test.args {
				operands[index] = flowir.NewOperandIRIn(flowir.NewExprArena(), source)
				args[index] = floweval.EvalAbstractReaderID(operands[index].Arena, operands[index].Expression, state)
			}
			if got := graphicsRuntimeResourcePrefixMutates(test.builtin, operands, args, state, test.effects); got != test.want {
				t.Fatalf("resource prefix mutation = %v, want %v", got, test.want)
			}
		})
	}
}

func TestGraphicsRuntimeResourcePrefixLeavesUnrelatedResourceEffects(t *testing.T) {
	state := floweval.MapStateView{Values: flowvalue.Env{"$STATE:GRAPHICS:0": flowvalue.Constant(1), "$STATE:GRAPHICS:1": flowvalue.Constant(1)}}
	operands := []flowir.OperandIR{flowir.NewOperandIRIn(flowir.NewExprArena(), `GDISPOSE(1) * 0`), flowir.NewOperandIRIn(flowir.NewExprArena(), `"Arial"`)}
	args := []flowvalue.Value{
		floweval.EvalAbstractReaderID(operands[0].Arena, operands[0].Expression, state),
		floweval.EvalAbstractReaderID(operands[1].Arena, operands[1].Expression, state),
	}
	if graphicsRuntimeResourcePrefixMutates("GSETFONT", operands, args, state, nil) {
		t.Fatal("unrelated graphics resource invalidated the target proof")
	}
}

func TestGraphicsResourceValidationTracksEveryRequiredResource(t *testing.T) {
	state := floweval.MapStateView{Values: flowvalue.Env{
		"$STATE:GRAPHICS:0":   flowvalue.Constant(1),
		"$STATE:GRAPHICS:1":   flowvalue.Constant(1),
		"$STATE:SPRITE:asset": flowvalue.Constant(1),
	}}
	cases := []struct {
		name    string
		args    []string
		values  []flowvalue.Value
		effects map[string]flowcall.Summary
		want    bool
	}{
		{"GDRAWSPRITE", []string{"0", "RELEASE_SPRITE()"}, []flowvalue.Value{flowvalue.Constant(0), flowvalue.StringConstant("asset")}, map[string]flowcall.Summary{"RELEASE_SPRITE": {Effects: contracts.EffectSprite}}, true},
		{"GDRAWG", []string{"0", "GDISPOSE(1) * 0 + 1"}, []flowvalue.Value{flowvalue.Constant(0), flowvalue.Constant(1)}, nil, true},
		{"SPRITEANIMEADDFRAME", []string{`"asset"`, "RELEASE_GRAPHICS()"}, []flowvalue.Value{flowvalue.StringConstant("asset"), flowvalue.Constant(0)}, map[string]flowcall.Summary{"RELEASE_GRAPHICS": {Effects: contracts.EffectGraphics}}, true},
		{"SPRITEANIMEADDFRAME", []string{`"asset"`, "RELEASE_SPRITE()"}, []flowvalue.Value{flowvalue.StringConstant("asset"), flowvalue.Constant(0)}, map[string]flowcall.Summary{"RELEASE_SPRITE": {Effects: contracts.EffectSprite}}, true},
		{"GDRAWGWITHMASK", []string{"0", "1", "GDISPOSE(1) * 0 + 2"}, []flowvalue.Value{flowvalue.Constant(0), flowvalue.Constant(1), flowvalue.Constant(2)}, nil, true},
		{"SPRITECREATE", []string{"CHANGE_SPRITE()", "0"}, []flowvalue.Value{flowvalue.StringConstant("asset"), flowvalue.Constant(0)}, map[string]flowcall.Summary{"CHANGE_SPRITE": {Effects: contracts.EffectSprite, ResourceValues: map[string]flowvalue.Value{"$STATE:SPRITE:other": flowvalue.Constant(1)}}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name+tc.args[0]+tc.args[1], func(t *testing.T) {
			operands := make([]flowir.OperandIR, len(tc.args))
			for i, source := range tc.args {
				operands[i] = flowir.NewOperandIRIn(flowir.NewExprArena(), source)
			}
			if got := graphicsRuntimeResourcePrefixMutates(tc.name, operands, tc.values, state, tc.effects); got != tc.want {
				t.Fatalf("prefix mutation = %v, want %v", got, tc.want)
			}
		})
	}
	if provablyReadsBuiltinValidation("GDRAWSPRITE", []flowvalue.Value{flowvalue.Constant(0)}, state) {
		t.Fatal("accepted a missing sprite argument")
	}
}
