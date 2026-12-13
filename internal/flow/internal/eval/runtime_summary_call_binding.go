package eval

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strconv"
	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func SummaryExpressionCallTargets(expression flowir.ExprRef) map[string]bool {
	targets := map[string]bool{}
	if expression.Arena == nil || !expression.Arena.Contains(expression.ID) {
		return targets
	}
	policy := flowcertificate.SummaryArenaNamePolicy(expression.Arena)
	var walk func(model.ExprID)
	walk = func(id model.ExprID) {
		if !expression.Arena.Contains(id) {
			return
		}
		node := expression.Arena.NodeAt(id)
		if node.Kind == model.ExprCall {
			if name := flowir.FunctionReferenceName(policy, expression.Arena.SymbolValue(node.Symbol())); name != "" {
				targets[name] = true
			}
		}
		switch node.Kind {
		case model.ExprUnary:
			walk(node.Left)
		case model.ExprBinary:
			walk(node.Left)
			walk(node.Right)
		case model.ExprConditional:
			walk(node.Left)
			walk(node.Right)
			walk(node.Third)
		case model.ExprCall, model.ExprArray:
			for index := range int(node.Count) {
				walk(expression.Arena.ArgumentAt(int(node.Left) + index))
			}
		}
	}
	walk(expression.ID)
	return targets
}

func CertifiedSummaryCallBindingsWithState(
	expression flowir.ExprRef,
	effects map[string]flowcall.Summary,
	state flowstate.Reader,
) (map[string]bool, bool) {
	if expression.Arena == nil || !expression.Arena.Contains(expression.ID) {
		return nil, false
	}
	policy := flowcertificate.SummaryArenaNamePolicy(expression.Arena)
	bound := map[string]bool{}
	var walk func(model.ExprID) bool
	walk = func(id model.ExprID) bool {
		if !expression.Arena.Contains(id) {
			return false
		}
		node := expression.Arena.NodeAt(id)
		if node.Kind == model.ExprCall {
			name := flowir.FunctionReferenceName(policy, expression.Arena.SymbolValue(node.Symbol()))
			summary, ok := effects[name]
			if !ok || !summary.Capability.CertifiesAnyFormalDependency() {
				for index := range int(node.Count) {
					if containsSummaryCallWithPolicy(expression.Arena, expression.Arena.ArgumentAt(int(node.Left)+index), effects, policy) {
						return false
					}
				}
				return true
			}
			if !summary.SourceRevision.Valid() || !summary.Capability.ValidForRevision(summary.SourceRevision) ||
				!summary.MayReturn || summary.ReturnState == flowcall.FunctionReturnNever ||
				!SummaryCallArityFlow(summary, int(node.Count)) {
				return false
			}
			for index := range int(node.Count) {
				actual := expression.Arena.ArgumentAt(int(node.Left) + index)
				var facts map[string]bool
				bundle := pksummary.SummaryCallCapability{Capability: summary.Capability, Revision: summary.SourceRevision, Debug: summary.Capability.Debug()}
				if bundle.BranchReturnRefIndex() == index {
					_, ok = evalCertifiedBranchReturn(
						abstractCallIR{arena: expression.Arena, name: name, args: expression.Arena.ArgSpan(node.Left, node.Count)},
						Context{Reader: state}, name,
					)
					if !ok {
						return false
					}
					facts = map[string]bool{}
				} else if bundle.ReadOnlyRefParameter(index) {
					facts, ok = readOnlyRefActualFacts(expression.Arena, expression.Arena.ArgSpan(node.Left, node.Count), summary, index, state)
				} else {
					facts, ok = summaryCallActualFactsWithState(expression.Arena, actual, effects, map[string]bool{}, state)
				}
				if !ok {
					return false
				}
				if !summary.Capability.CertifiesFormalDependency(index) {
					continue
				}
				for fact := range facts {
					bound[fact] = true
				}
			}
			return true
		}
		switch node.Kind {
		case model.ExprUnary:
			return walk(node.Left)
		case model.ExprBinary:
			return walk(node.Left) && walk(node.Right)
		case model.ExprConditional:
			return walk(node.Left) && walk(node.Right) && walk(node.Third)
		case model.ExprArray:
			for index := range int(node.Count) {
				if !walk(expression.Arena.ArgumentAt(int(node.Left) + index)) {
					return false
				}
			}
		}
		return true
	}
	if !walk(expression.ID) {
		return nil, false
	}
	return bound, true
}

func readOnlyRefActualFacts(arena *flowir.Arena, args []model.ExprID, summary flowcall.Summary, parameter int, state flowstate.Reader) (map[string]bool, bool) {
	if parameter < 0 || parameter >= len(args) || arena == nil || !arena.Contains(args[parameter]) || arena.NodeAt(args[parameter]).Kind != model.ExprName || parameter >= len(summary.ReturnParams) {
		return nil, false
	}
	actual := args[parameter]
	policy := arena.ArenaPolicy()
	base := flowir.StateName(policy, pkpolicy.NameVariables, arena.SymbolValue(arena.NodeAt(actual).Symbol()))
	formal, _, _ := strings.Cut(flowir.StateName(policy, pkpolicy.NameVariables, summary.ReturnParams[parameter]), ":")
	ref := summary.ReturnExpr
	facts := map[string]bool{}
	var visit func(model.ExprID) bool
	visit = func(id model.ExprID) bool {
		if ref.Arena == nil || !ref.Arena.Contains(id) {
			return false
		}
		node := ref.Arena.NodeAt(id)
		if node.Kind == model.ExprCall {
			return false
		}
		if (node.Kind == model.ExprName || node.Kind == model.ExprArray) && flowir.StateName(policy, pkpolicy.NameVariables, ref.Arena.SymbolValue(node.Symbol())) == formal {
			suffix := ":0"
			if node.Kind == model.ExprArray {
				if node.Count < 1 || node.Count > 2 {
					return false
				}
				suffix = ""
				for i := range int(node.Count) {
					value, dependencies, ok := flowcertificate.RefReturnCoordinate(ref.Arena, ref.Arena.ArgumentAt(int(node.Left)+i), summary, arena, args, state)
					if !ok || value < 0 {
						return false
					}
					for dependency := range dependencies {
						facts[dependency] = true
					}
					suffix += ":" + strconv.Itoa(value)
				}
			}
			facts[flowvalue.AbstractArrayPrefix+base+suffix] = true
			return true
		}
		switch node.Kind {
		case model.ExprUnary:
			return visit(node.Left)
		case model.ExprBinary:
			return visit(node.Left) && visit(node.Right)
		case model.ExprConditional:
			return visit(node.Left) && visit(node.Right) && visit(node.Third)
		case model.ExprArray:
			for i := range int(node.Count) {
				if !visit(ref.Arena.ArgumentAt(int(node.Left) + i)) {
					return false
				}
			}
		}
		return true
	}
	return facts, visit(ref.ID)
}

func SummaryCallArityFlow(summary flowcall.Summary, provided int) bool {
	total := summary.ParameterCount
	if total == 0 {
		total = len(summary.ReturnParams)
	}
	if provided > total {
		return false
	}
	for index := provided; index < total; index++ {
		if index >= len(summary.ParameterOptional) || !summary.ParameterOptional[index] {
			return false
		}
		if summary.RefParams[index] {
			return false
		}
		if index >= len(summary.ParameterDefaults) || summary.ParameterDefaults[index] == "" {
			return false
		}
		if _, ok := flowcertificate.SummaryDefaultValue(summary.ParameterDefaults[index]); !ok {
			return false
		}
	}
	return true
}

func containsSummaryCall(arena *flowir.Arena, id model.ExprID, effects map[string]flowcall.Summary) bool {
	return containsSummaryCallWithPolicy(arena, id, effects, flowcertificate.SummaryArenaNamePolicy(arena))
}

func containsSummaryCallWithPolicy(arena *flowir.Arena, id model.ExprID, effects map[string]flowcall.Summary, policy pkpolicy.NamePolicy) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprCall {
		if name := flowir.FunctionReferenceName(policy, arena.SymbolValue(node.Symbol())); name != "" {
			if _, ok := effects[name]; ok {
				return true
			}
		}
	}
	switch node.Kind {
	case model.ExprUnary:
		return containsSummaryCallWithPolicy(arena, node.Left, effects, policy)
	case model.ExprBinary:
		return containsSummaryCallWithPolicy(arena, node.Left, effects, policy) || containsSummaryCallWithPolicy(arena, node.Right, effects, policy)
	case model.ExprConditional:
		return containsSummaryCallWithPolicy(arena, node.Left, effects, policy) || containsSummaryCallWithPolicy(arena, node.Right, effects, policy) || containsSummaryCallWithPolicy(arena, node.Third, effects, policy)
	case model.ExprCall, model.ExprArray:
		for index := range int(node.Count) {
			if containsSummaryCallWithPolicy(arena, arena.ArgumentAt(int(node.Left)+index), effects, policy) {
				return true
			}
		}
	}
	return false
}

func summaryCallActualFacts(arena *flowir.Arena, id model.ExprID) (map[string]bool, bool) {
	return summaryCallActualFactsWithState(arena, id, nil, map[string]bool{}, nil)
}

func summaryCallActualFactsWithState(arena *flowir.Arena, id model.ExprID, effects map[string]flowcall.Summary, stack map[string]bool, state flowstate.Reader) (map[string]bool, bool) {
	return summaryCallActualFactsWithStatePolicy(arena, id, effects, stack, state, flowcertificate.SummaryArenaNamePolicy(arena))
}

func summaryCallActualFactsWithStatePolicy(arena *flowir.Arena, id model.ExprID, effects map[string]flowcall.Summary, stack map[string]bool, state flowstate.Reader, policy pkpolicy.NamePolicy) (map[string]bool, bool) {
	if arena == nil || !arena.Contains(id) {
		return nil, false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger, model.ExprString:
		return map[string]bool{}, true
	case model.ExprName:
		name, ok := policy.Normalize(pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()))
		if !ok || name == "" || name[0] == '$' {
			return nil, false
		}
		return map[string]bool{name: true}, true
	case model.ExprUnary:
		return summaryCallActualFactsWithStatePolicy(arena, node.Left, effects, stack, state, policy)
	case model.ExprBinary:
		return mergeSummaryCallActualFactsWithStatePolicy(arena, node.Left, node.Right, effects, stack, state, policy)
	case model.ExprConditional:
		left, ok := mergeSummaryCallActualFactsWithStatePolicy(arena, node.Left, node.Right, effects, stack, state, policy)
		if !ok {
			return nil, false
		}
		return mergeSummaryCallActualFactsWithStateIntoPolicy(arena, left, node.Third, effects, stack, state, policy)
	case model.ExprArray:
		name, ok := policy.Normalize(pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()))
		if !ok || name == "" {
			return nil, false
		}
		facts := map[string]bool{flowvalue.AbstractArrayPrefix + name: true}
		var suffix string
		for index := range int(node.Count) {
			child := arena.ArgumentAt(int(node.Left) + index)
			value := arena.NodeAt(child)
			if value.Kind == model.ExprInteger {
				suffix += ":" + strconv.Itoa(value.Integer())
				continue
			}
			if value.Kind == model.ExprBinary {
				if state == nil {
					return nil, false
				}
				_, leaves, ok := flowcertificate.SummaryIndexExpressionEncoding(arena, child)
				if !ok {
					return nil, false
				}
				indexValue, ok := evalSummaryIndexExpression(arena, child, state)
				if !ok {
					return nil, false
				}
				suffix += ":" + strconv.Itoa(indexValue)
				for leaf := range leaves {
					facts[leaf] = true
				}
				continue
			}
			if state == nil || value.Kind != model.ExprName {
				return nil, false
			}
			indexName, ok := policy.Normalize(pkpolicy.NameVariables, arena.SymbolValue(value.Symbol()))
			if !ok {
				return nil, false
			}
			indexValue, found := state.LookupFact(flowstate.NewFactKey(indexName))
			if !found || !indexValue.IsConstant() || indexValue.Min < 0 {
				return nil, false
			}
			suffix += ":" + strconv.Itoa(indexValue.Min)
			facts[indexName] = true
		}
		delete(facts, flowvalue.AbstractArrayPrefix+name)
		facts[flowvalue.AbstractArrayPrefix+name+suffix] = true
		return facts, true
	case model.ExprCall:
		name := flowir.FunctionReferenceName(policy, arena.SymbolValue(node.Symbol()))
		callee, ok := effects[name]
		if !ok || callee.Capability == nil || !callee.Capability.MatchesName(name) || !callee.Capability.CertifiesPureCall() || !callee.Capability.CertifiesDependencies() || stack[name] || !SummaryCallArityFlow(callee, int(node.Count)) {
			return nil, false
		}
		stack[name] = true
		defer delete(stack, name)
		facts := map[string]bool{}
		for _, fact := range callee.ReturnDeps.Globals {
			if !callee.Capability.CertifiesGlobalDependency(fact) {
				return nil, false
			}
			facts[fact] = true
		}
		for _, fact := range callee.ReturnDeps.GlobalElements {
			if !callee.Capability.CertifiesGlobalElementDependency(fact) {
				return nil, false
			}
			facts[fact] = true
		}
		for index := 0; index < int(node.Count); index++ {
			actualFacts := facts
			if !callee.Capability.CertifiesFormalDependency(index) {
				actualFacts = map[string]bool{}
			}
			actual, valid := summaryCallActualFactsWithStatePolicy(arena, arena.ArgumentAt(int(node.Left)+index), effects, stack, state, policy)
			if !valid {
				return nil, false
			}
			for fact := range actual {
				actualFacts[fact] = true
			}
		}
		return facts, true
	default:
		return nil, false
	}
}

func evalSummaryIndexExpression(arena *flowir.Arena, id model.ExprID, state flowstate.Reader) (int, bool) {
	canonical, _, ok := flowcertificate.SummaryIndexExpressionEncoding(arena, id)
	if !ok {
		return 0, false
	}
	value, _, ok := flowcertificate.ResolveSummaryIndexExpression(flowcertificate.EncodeSummaryIndexExpression(canonical), state)
	return value, ok
}

func mergeSummaryCallActualFactsWithStatePolicy(arena *flowir.Arena, left, right model.ExprID, effects map[string]flowcall.Summary, stack map[string]bool, state flowstate.Reader, policy pkpolicy.NamePolicy) (map[string]bool, bool) {
	facts, ok := summaryCallActualFactsWithStatePolicy(arena, left, effects, stack, state, policy)
	if !ok {
		return nil, false
	}
	return mergeSummaryCallActualFactsWithStateIntoPolicy(arena, facts, right, effects, stack, state, policy)
}

func mergeSummaryCallActualFactsWithStateIntoPolicy(arena *flowir.Arena, facts map[string]bool, id model.ExprID, effects map[string]flowcall.Summary, stack map[string]bool, state flowstate.Reader, policy pkpolicy.NamePolicy) (map[string]bool, bool) {
	right, ok := summaryCallActualFactsWithStatePolicy(arena, id, effects, stack, state, policy)
	if !ok {
		return nil, false
	}
	for name := range right {
		facts[name] = true
	}
	return facts, true
}
