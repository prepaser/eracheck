package eval

import (
	"testing"

	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	model "github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func scopedTestPolicy() pkpolicy.NamePolicy {
	return pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchFold, Functions: pkpolicy.NameMatchExact, Labels: pkpolicy.NameMatchExact, Configured: true}
}

func TestQualifiedLocalUsesVariableAndFunctionPolicies(t *testing.T) {
	policy := scopedTestPolicy()
	if got := flowir.ScopedVariableNameWithOwner(policy, "local@a", "A"); got != "LOCAL@a" {
		t.Fatalf("remote qualified local = %q", got)
	}
	if got := flowir.ScopedVariableNameWithOwner(policy, "local@A", "A"); got != "LOCAL" {
		t.Fatalf("current qualified local = %q", got)
	}
}

func TestQualifiedRefActualAliasesCurrentOwner(t *testing.T) {
	policy := scopedTestPolicy()
	actual := flowir.ActualIR{Value: modelActualName("ARG@Caller"), Parsed: true}
	got := flowcertificate.RuntimeFactCallActuals(flowcall.InvocationWithActuals("SET", []string{"ARG@Caller"}, []flowir.ActualIR{actual}, false, false), policy)
	if len(got) != 1 || got[0].Kind != application.CallSiteActualName || got[0].Name != "ARG@Caller" {
		t.Fatalf("qualified current-owner actual = %#v", got)
	}
}

func modelActualName(name string) model.ActualOperand {
	return model.ActualOperand{Kind: model.ActualName, Name: name}
}

func TestQualifiedRefWitnessKeepsSourceActual(t *testing.T) {
	policy := scopedTestPolicy()
	invocation := flowcall.InvocationWithActuals("SET", []string{"ARG@MAIN"}, []flowir.ActualIR{{Value: modelActualName("ARG@MAIN"), Parsed: true}}, false, false)
	normalized := flowcertificate.NormalizeInvocationWithOwner(invocation, policy, "MAIN")
	if got := normalized.Actuals[0].Value.Name; got != "ARG" {
		t.Fatalf("state actual = %q", got)
	}
	source := flowcertificate.RuntimeFactCallActuals(normalized, policy)
	if len(source) != 1 || source[0].Name != "ARG@MAIN" {
		t.Fatalf("source actuals = %#v", source)
	}
}

func TestQualifiedRefTransferUpdatesCurrentOwnerOnly(t *testing.T) {
	policy := scopedTestPolicy()
	state := abstractEnv{"ARG": constant(0), "$CONTEXT:FUNCTION": stringConstant("Caller")}
	out := MapStateView{Values: state, NamePolicy: policy}
	summary := certifiedEffectSummary(flowcall.Summary{RefParams: map[int]bool{0: true}, RefWhole: map[int]bool{0: true}, RefValues: map[int]flowvalue.Value{0: constant(7)}, CertifiedPost: flowcall.PostValueCertification{Refs: map[int]bool{0: true}}})
	current := flowcall.InvocationWithActuals("SET", []string{"ARG@Caller"}, []flowir.ActualIR{{Value: modelActualName("ARG@Caller"), Parsed: true}}, false, false)
	applyFunctionEffectStateWithCallSite(out, summary, current, false)
	if state["ARG"].Min != 7 {
		t.Fatalf("current-owner REF transfer = %#v", state)
	}
	state = abstractEnv{"ARG": constant(0), "$CONTEXT:FUNCTION": stringConstant("Caller")}
	out = MapStateView{Values: state, NamePolicy: policy}
	remote := flowcall.InvocationWithActuals("SET", []string{"ARG@Other"}, []flowir.ActualIR{{Value: modelActualName("ARG@Other"), Parsed: true}}, false, false)
	applyFunctionEffectStateWithCallSite(out, summary, remote, false)
	if state["ARG"].Min != 0 {
		t.Fatalf("remote-owner REF transfer aliased caller: %#v", state)
	}
}
