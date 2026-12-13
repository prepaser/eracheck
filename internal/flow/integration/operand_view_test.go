package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"testing"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestClassifyActualUsesArenaNamePolicy(t *testing.T) {
	policy := pkpolicy.NamePolicy{
		Variables:  pkpolicy.NameMatchExact,
		Functions:  pkpolicy.NameMatchExact,
		Labels:     pkpolicy.NameMatchExact,
		Configured: true,
	}
	classify := func(policy pkpolicy.NamePolicy, source string) model.ActualOperand {
		arena := flowir.NewExprArena()
		arena.NamePolicy = policy
		return floweval.ClassifyActual(flowir.NewOperandIRIn(arena, source))
	}

	actual := classify(policy, "foo")
	if actual.Kind != model.ActualName || actual.Name != "foo" {
		t.Fatalf("exact actual = %#v", actual)
	}

	foldPolicy := pkpolicy.NamePolicy{
		Variables:  pkpolicy.NameMatchFold,
		Functions:  pkpolicy.NameMatchFold,
		Labels:     pkpolicy.NameMatchFold,
		Configured: true,
	}
	actual = classify(foldPolicy, "foo")
	if actual.Kind != model.ActualName || actual.Name != "FOO" {
		t.Fatalf("folded actual = %#v", actual)
	}

	unknownPolicy := pkpolicy.NamePolicy{
		Variables:  pkpolicy.NameMatchUnknown,
		Functions:  pkpolicy.NameMatchExact,
		Labels:     pkpolicy.NameMatchExact,
		Configured: true,
	}
	actual = classify(unknownPolicy, "foo")
	if actual.Kind != model.ActualUnknown || actual.Name != "" {
		t.Fatalf("unknown actual = %#v", actual)
	}

	actual = classify(pkpolicy.NamePolicy{
		Variables: pkpolicy.NameMatchFold, Functions: pkpolicy.NameMatchExact,
		Labels: pkpolicy.NameMatchExact, Configured: true,
	}, "LOCAL@Other")
	if actual.Kind != model.ActualName || actual.Name != "LOCAL@Other" {
		t.Fatalf("qualified exact-owner actual = %#v", actual)
	}
}
