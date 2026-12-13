package eval

import (
	"slices"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func applyFormChoices(ir flowir.Statement, state flowstate.Editor, effects map[string]flowcall.Summary, invocation flowcall.SummaryInvocation, runtime *flowcertificate.SourceAuthorities) bool {
	if runtime == nil || runtime.CfgAuthority == nil || invocation.Tail {
		return false
	}
	authority := runtime.CfgAuthority
	targets := invocation.Alternatives
	args, ok := application.VerifyFormChoiceArguments(authority, flowir.StatementFunctionOwner(ir), ir.Statement().Text, targets)
	if !ok || !slices.Equal(args, invocation.Args) {
		return false
	}
	visible := engine.TerminalGlobals(authority, flowir.StatementFunctionOwner(ir), targets...)
	for _, target := range targets {
		summary, found := effects[target]
		callee, revision, present := engine.CurrentCallee(authority, target)
		if !found || !present || summary.Capability == nil || !revision.Matches(summary.SourceRevision) || !summary.Capability.ValidForSource(callee) || !flowcall.AbstractWritesCertified(summary) {
			return false
		}
		for name, written := range summary.Globals {
			if written && !slices.Contains(visible, name) {
				return false
			}
		}
		if len(summary.GlobalElements) != 0 {
			return false
		}
	}
	base := cloneEvaluationState(Context{Reader: state, Editor: state})
	var merged flowstate.State
	for _, target := range targets {
		branch := cloneEvaluationState(base)
		candidate := invocation
		candidate.Target, candidate.Alternatives = target, nil
		applyFunctionEffectStateWithCommand(branch.Editor, effects[target], candidate, false, ir.Statement().Command)
		if merged == nil {
			merged = branch.Editor.(flowstate.State)
		} else {
			merged = merged.JoinAbstractState(branch.Editor.(flowstate.State))
		}
	}
	if merged == nil {
		return false
	}
	state.ClearMutableFacts()
	merged.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
		state.SetFact(key, value)
		return true
	})
	return true
}
