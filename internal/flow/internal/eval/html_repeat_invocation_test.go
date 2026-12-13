package eval

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func TestHTMLWidthRepeatedInvocationRequiresStablePost(t *testing.T) {
	stable := certifiedEffectSummary(flowcall.Summary{
		Effects:       contracts.EffectEngine,
		Globals:       map[string]bool{"USER_X": true},
		GlobalValues:  map[string]flowvalue.Value{"USER_X": flowvalue.Constant(1)},
		CertifiedPost: flowcall.PostValueCertification{Globals: map[string]bool{"USER_X": true}},
	})
	invocation := effectInvocation("MUTATE")
	if !repeatSafeInvocation(invocation, map[string]flowcall.Summary{"MUTATE": stable}) {
		t.Fatal("certified constant global post was not preserved")
	}
	for name, summary := range map[string]flowcall.Summary{
		"unknown global post": certifiedEffectSummary(flowcall.Summary{Globals: map[string]bool{"USER_X": true}}),
		"reference write":     certifiedEffectSummary(flowcall.Summary{RefParams: map[int]bool{0: true}}),
		"resource transition": certifiedEffectSummary(flowcall.Summary{Effects: contracts.EffectMap}),
		"unknown write":       certifiedEffectSummary(flowcall.Summary{UnknownWrites: flowcall.UnknownWriteGlobals}),
	} {
		t.Run(name, func(t *testing.T) {
			if repeatSafeInvocation(invocation, map[string]flowcall.Summary{"MUTATE": summary}) {
				t.Fatalf("unsafe repeated invocation was certified: %#v", summary)
			}
		})
	}
	if repeatSafeInvocation(effectInvocation("MUTATE", "USER_X"), map[string]flowcall.Summary{"MUTATE": stable}) {
		t.Fatal("invocation with re-evaluated arguments was treated as repeat-safe")
	}
}

func TestHTMLWidthCallRespectsBuiltinAvailabilityAndShadowing(t *testing.T) {
	arena := flowir.NewExprArena()
	args := []flowir.OperandIR{flowir.NewOperandIRIn(arena, `""`), flowir.NewOperandIRIn(arena, "MUTATE()")}
	for _, test := range []struct {
		name  string
		facts flowvalue.Env
		want  pkexpr.ArgumentEvaluation
	}{
		{"modern builtin", flowvalue.Env{flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)}, pkexpr.ArgumentSkipped},
		{"unknown profile", nil, pkexpr.ArgumentMayEvaluate},
		{"legacy user function", flowvalue.Env{flowvalue.AbstractEmuera1824ProfileFact: flowvalue.Constant(1), flowvalue.AbstractUserFunctionPrefix + "HTML_STRINGLINES": flowvalue.Constant(1)}, pkexpr.ArgumentMustEvaluate},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := MapStateView{Values: test.facts}
			if got := InvocationArgumentEvaluation("HTML_STRINGLINES", 1, args, state); got != test.want {
				t.Fatalf("argument evaluation = %v, want %v", got, test.want)
			}
		})
	}
}
