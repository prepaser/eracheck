package cfg

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

// cfgHooks is the narrow boundary between CFG propagation and proof/evaluation
// services. CFG code only needs these operations; it must not know the
// verifier's concrete state or implementation.
type Hooks interface {
	PreserveFacts(at int, node Node, before flowstate.Reader, after flowstate.Editor)
	ResolveForm(node Node, state flowstate.Reader, functionName string) (flowcall.Call, bool)
	RefineResourceEdge(at, next int, in flowstate.Reader) (string, flowvalue.Value, bool)
}

func refineResourceEdge(hooks Hooks, nodes []Node, at, next int, state flowstate.Editor) {
	if hooks == nil {
		return
	}
	if _, empty := hooks.(EmptyCFGHooks); empty {
		return
	}
	ir := CfgNodeIR(nodes[at])
	if ir.UncertainOperands() || !ir.CachedExpression().Parsed {
		return
	}
	switch nodes[at].Command() {
	case "IF", "ELSEIF", "WHILE", "LOOP", "SIF":
		if name, value, ok := hooks.RefineResourceEdge(at, next, state); ok {
			state.SetFact(flowstate.NewFactKey(name), value)
		}
	}
}

func RequireCFGHooks(hooks Hooks) Hooks {
	if hooks == nil {
		panic("flow: cfg hooks are required")
	}
	return hooks
}

func preserveCFGFacts(hooks Hooks, at int, node Node, before flowstate.Reader, after flowstate.Editor) {
	if !node.CaseConstructionMayMutate {
		RequireCFGHooks(hooks).PreserveFacts(at, node, before, after)
	}
}

func FirstCFGHook(hooks []Hooks) Hooks {
	if len(hooks) == 0 {
		return nil
	}
	return hooks[0]
}
