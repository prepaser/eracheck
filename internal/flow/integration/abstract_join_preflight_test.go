package integration

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestJoinEnvChangesNeverMissesAnAllocatedJoinChange(t *testing.T) {
	factsA, factsB := &flowir.Arena{}, &flowir.Arena{}
	values := []flowvalue.Value{
		flowvalue.Constant(0), flowvalue.Constant(1), flowvalue.Interval(-1, 2), flowvalue.StringConstant("x"), flowvalue.Unknown(),
		{Kind: flowvalue.IntervalValue, Min: 1, Max: 1, Proof: flowvalue.AbstractJoinProof, Dependencies: "A\x1fB"},
		{Kind: flowvalue.IntervalValue, Min: 1, Max: 1, Proof: flowvalue.AbstractJoinProof, Dependencies: "A"},
		{Kind: flowvalue.IntervalValue, Min: 1, Max: 1, Proof: flowvalue.AbstractJoinProof, Dependencies: "B\x1fA"},
		{Kind: flowvalue.IntervalValue, Min: 1, Max: 1, Proof: flowvalue.AbstractJoinProof, Dependencies: "A\x1fA"},
		{Kind: flowvalue.IntervalValue, Min: 1, Max: 1, Proof: flowvalue.AbstractJoinProof, Dependencies: "A\x1f\x1fB"},
		{Kind: flowvalue.IntervalValue, Min: 0, Max: 3, Proof: flowvalue.AbstractJoinProof, Dependencies: "A\x1fB"},
		{Kind: flowvalue.IntervalValue, Min: 1, Max: 2, Proof: flowvalue.AbstractJoinProof, Dependencies: "A"},
		{Kind: flowvalue.StringValue, Text: "x", Proof: flowvalue.AbstractJoinProof, Dependencies: "A\x1fB"},
	}
	var envs []flowvalue.Env
	envs = append(envs, nil, flowvalue.Env{})
	for _, x := range values {
		envs = append(envs, flowvalue.Env{"X": x})
		for _, y := range values {
			envs = append(envs, flowvalue.Env{"X": x, "Y": y})
		}
	}
	for _, facts := range []flowvalue.Value{
		{Min: 1, Expression: flowir.ExprRef{Arena: factsA}},
		{Min: 2, Expression: flowir.ExprRef{Arena: factsA}},
		{Min: 1, Expression: flowir.ExprRef{Arena: factsB}},
	} {
		envs = append(envs, flowvalue.Env{flowvalue.AbstractFactsKey: facts})
		for _, x := range values {
			envs = append(envs, flowvalue.Env{flowvalue.AbstractFactsKey: facts, "X": x})
		}
	}

	for leftIndex, left := range envs {
		for rightIndex, right := range envs {
			joined := flowvalue.JoinEnv(left, right)
			if !flowvalue.JoinEnvChanges(left, right) && !flowvalue.EqualEnv(left, joined) {
				t.Fatalf("left %d, right %d: preflight missed a change: %#v -> %#v", leftIndex, rightIndex, left, joined)
			}
		}
	}
	left := flowvalue.Env{"X": {
		Kind: flowvalue.IntervalValue, Min: 0, Max: 3, Proof: flowvalue.AbstractJoinProof, Dependencies: "A\x1fB",
	}}
	right := flowvalue.Env{"X": {
		Kind: flowvalue.IntervalValue, Min: 1, Max: 2, Proof: flowvalue.AbstractJoinProof, Dependencies: "A",
	}}
	if joined := flowvalue.JoinEnv(left, right); !flowvalue.EqualEnv(left, joined) {
		t.Fatalf("subset dependency join changed state: %#v", joined)
	}
}
