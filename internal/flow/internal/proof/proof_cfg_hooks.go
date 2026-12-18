package proof

import (
	"strings"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
)

// runtimeCFGHooks is the proof/evaluation-side implementation of the narrow
// CFG hook contract. Keeping it outside cfg_hooks.go makes the dependency
// direction explicit for the package split.
type runtimeCFGHooks struct {
	verifier  runtimeFactLineageVerifier
	actuals   *flowir.Arena
	scratch   *flowir.Arena
	form      *flowcertificate.FormCache
	localForm flowcertificate.FormCache
}

func newRuntimeCFGHooks(nodes []flowcfg.Node, edges []flowgraph.EdgeSet, initial flowvalue.Env, effects map[string]flowcall.Summary, invocations map[flowir.Location][]flowcall.SummaryInvocation, proof *flowcertificate.SourceAuthorities, scratch ...*flowcfg.Frame) flowcfg.Hooks {
	preserves, forms, resources := false, false, false
	profile := flowcertificate.KernelProofProfile(floweval.MapStateAccess(initial))
	for _, node := range nodes {
		command := node.Command()
		preserves = preserves || command == "NEXT" || command == "BREAK"
		forms = forms || flowir.IsFormCall(command)
		if _, _, _, ok := resourceExistenceConditionFactWithProfile(node, profile); ok {
			resources = true
		}
	}
	if !preserves && !forms && !resources {
		return flowcfg.EmptyCFGHooks{}
	}
	hook := &runtimeCFGHooks{verifier: runtimeFactLineageVerifier{
		proof: proof, nodes: nodes, edges: edges, initial: initial,
		effects: effects, invocations: invocations,
	}}
	if !forms {
		return hook
	}
	if len(scratch) != 0 && scratch[0] != nil {
		hook.actuals = scratch[0].FormArena()
		hook.scratch = hook.actuals
		hook.form = scratch[0].FormCache()
	} else {
		hook.actuals = selectFormScratch(nil)
		hook.scratch = hook.actuals
		hook.form = &hook.localForm
	}
	return hook
}

func (h *runtimeCFGHooks) PreserveFacts(at int, node flowcfg.Node, before flowstate.Reader, after flowstate.Editor) {
	v := &h.verifier
	preserveEnclosingForRangeState(v.nodes, at, before, after, v.effects, v.invocations, v.proof)
	preserveForCounterExitState(v.nodes, at, before, after, v.effects, v.invocations, v.proof)
}

func (h *runtimeCFGHooks) ResolveForm(node flowcfg.Node, state flowstate.Reader, functionName string) (flowcall.Call, bool) {
	actuals, scratch, form := h.actuals, h.scratch, h.form
	if node.Command() == "TRYCALLFORM" {
		if call, ok := h.resolveFormChoices(node, state, functionName); ok {
			return call, true
		}
	}
	if call, ok := abstractFormCallReaderTransientIn(node, state, functionName, actuals, scratch, form); ok {
		return call, true
	}
	return h.resolveFormChoices(node, state, functionName)
}

func (h *runtimeCFGHooks) formChoices(node flowcfg.Node, functionName string) ([]string, []string, bool) {
	if !application.FormChoiceCall(node.Command()) || !strings.Contains(node.Operands(), "%") || h.verifier.proof == nil || functionName == "" {
		return nil, nil, false
	}
	ir := flowcfg.CfgNodeIR(node)
	if ir.UncertainOperands() || ir.ConditionalPresence() {
		return nil, nil, false
	}
	return application.VerifyFormChoiceSet(h.verifier.proof.CfgAuthority, functionName, ir.Statement().Text)
}

// A tentative transfer can miss targets certified later in the same function.
func (h *runtimeCFGHooks) recordDynamicCalls(v *runtimeFactLineageVerifier, functionName string) {
	if v.proof == nil || functionName == "" || h.form == nil {
		return
	}
	for i, node := range v.nodes {
		if !flowir.IsFormCall(node.Command()) || node.TargetName() != "" {
			continue
		}
		if _, reached := v.states.Reader(i); !reached {
			continue
		}
		_, parts, _, typed := flowcfg.CfgNodeIR(node).CachedFormTarget()
		at := node.Location()
		if !typed || !formTargetHasDynamicPart(parts) || at.File == "" || at.Line <= 0 {
			continue
		}
		_, resolved := v.lineage.formTargets[i]
		if !resolved && node.AbsentFormCall == nil {
			_, _, resolved = h.formChoices(node, functionName)
		}
		v.proof.RecordDynamicCall(at, resolved || node.AbsentFormCall != nil)
	}
}

func (h *runtimeCFGHooks) resolveFormChoices(node flowcfg.Node, state flowstate.Reader, functionName string) (flowcall.Call, bool) {
	targets, args, ok := h.formChoices(node, functionName)
	if !ok {
		return flowcall.Call{}, false
	}
	actuals := h.actuals
	argStrings, argKnown := floweval.ArgumentTypes(args, nil, nil)
	if actuals != nil {
		actuals.NamePolicy = flowstate.ReaderIdentifierPolicy(state)
	}
	return flowcall.Call{Fn: functionName, Op: node.Command(), At: node.Location(), Alternatives: targets,
		Optional: node.Command() == "TRYCALLFORM", TargetDefined: true, TargetDefinite: true,
		Args: args, Actuals: floweval.TypedActualsIn(actuals, args), ArgStrings: argStrings, ArgKnown: argKnown}, true
}

func (h *runtimeCFGHooks) RefineResourceEdge(at, next int, in flowstate.Reader) (string, flowvalue.Value, bool) {
	return resourceExistenceEdgeFact(h.verifier.nodes, at, next, in)
}
