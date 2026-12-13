package summary

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func canonicalParameterReturn(
	plan flowcall.FunctionReturnPlan,
	f flowir.Function,
	globals map[string]flowir.GlobalDecl,
	pure func(string) bool,
	policy pkpolicy.NamePolicy,
) (flowvalue.Value, bool) {
	if !pure(flowir.StateName(policy, pkpolicy.NameFunctions, f.Name)) || !plan.ParameterValid || plan.ParameterDefault || !validFormalTargets(f) ||
		len(plan.ParameterReturns) == 0 {
		return flowvalue.Value{}, false
	}
	params := map[string]bool{}
	indexedRefs := map[string]bool{}
	for index, param := range f.ParamTargets {
		target := flowir.FormalTargetForName(param, policy)
		params[target] = true
		if base, ok := strings.CutSuffix(target, ":0"); ok {
			params[base] = true
			if index < len(f.ParamRefs) && f.ParamRefs[index] {
				params[flowvalue.AbstractArrayPrefix+base] = true
				indexedRefs[base] = true
			}
		}
	}
	if len(params) == 0 {
		for _, param := range f.ParamNames {
			params[flowir.FormalTargetForName(param, policy)] = true
		}
	}
	for name, global := range globals {
		if global.Known && global.Count == 1 {
			name = flowir.StateName(policy, pkpolicy.NameVariables, name)
			params[name] = true
			params[name+":0"] = true
			params[flowvalue.AbstractArrayPrefix+name] = true
		}
	}
	ref := plan.ParameterReturns[0]
	for _, candidate := range plan.ParameterReturns {
		if !sameExpressionRef(ref, candidate) ||
			!summaryExpressionSafeLookupFormal(candidate.Arena, candidate.ID, params, pure, f.StringReturn, indexedRefs, policy) ||
			!canonicalReturnAliasFree(candidate, f, policy) {
			return flowvalue.Value{}, false
		}
	}
	return flowvalue.Value{
		Kind: flowvalue.StringValue, Text: flowir.ExpressionSourceID(ref.Arena, ref.ID), Expression: ref,
		Dependencies: strings.Join(formalTargets(f, policy), "\x1f"),
	}, true
}

func sameExpressionRef(left, right flowir.ExprRef) bool {
	return flowir.SameExpressionNode(left.Arena, left.ID, right.Arena, right.ID)
}

func canonicalReturnAliasFree(ref flowir.ExprRef, f flowir.Function, policy pkpolicy.NamePolicy) bool {
	if ref.Arena == nil || ref.ID == 0 {
		return false
	}
	refs := make(map[string]bool, len(f.ParamNames))
	for index, name := range f.ParamNames {
		refs[flowir.StateName(policy, pkpolicy.NameVariables, name)] = index < len(f.ParamRefs) && f.ParamRefs[index]
	}
	return canonicalReturnAliasFreeID(ref.Arena, ref.ID, refs, flowcertificate.NumericRefIndexSlots(f), policy)
}

func canonicalReturnAliasFreeID(arena *flowir.Arena, id model.ExprID, refs map[string]bool, slots []string, policy pkpolicy.NamePolicy) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger, model.ExprString, model.ExprName:
		return true
	case model.ExprUnary:
		return canonicalReturnAliasFreeID(arena, node.Left, refs, slots, policy)
	case model.ExprBinary:
		return canonicalReturnAliasFreeID(arena, node.Left, refs, slots, policy) &&
			canonicalReturnAliasFreeID(arena, node.Right, refs, slots, policy)
	case model.ExprConditional:
		return canonicalReturnAliasFreeID(arena, node.Left, refs, slots, policy) &&
			canonicalReturnAliasFreeID(arena, node.Right, refs, slots, policy) &&
			canonicalReturnAliasFreeID(arena, node.Third, refs, slots, policy)
	case model.ExprArray:
		if refs[flowir.StateName(policy, pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()))] {
			if node.Count < 1 || node.Count > 2 {
				return false
			}
			for i := range int(node.Count) {
				coordinate := arena.ArgumentAt(int(node.Left) + i)
				index, ok := flowir.EvalConstID(arena, coordinate, nil)
				if ok && index >= 0 {
					continue
				}
				if _, _, formal := flowcertificate.RefFormalCoordinate(arena, coordinate, slots); !formal {
					return false
				}
			}
			return true
		}
	}
	if node.Kind != model.ExprCall && node.Kind != model.ExprArray {
		return false
	}
	for i := range int(node.Count) {
		if !canonicalReturnAliasFreeID(arena, arena.ArgumentAt(int(node.Left)+i), refs, slots, policy) {
			return false
		}
	}
	return true
}

func assignReturnCandidate(
	f flowir.Function,
	unsafe bool,
	globals map[string]flowir.GlobalDecl,
	summary flowcall.Summary,
	candidate *functionSummaryCandidate,
	policies ...pkpolicy.NamePolicy,
) flowcall.Summary {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	summary.ReturnValue = flowvalue.Unknown()
	summary.ReturnExpression = ""
	summary.ReturnExpr = flowir.ExprRef{}
	summary.ReturnParams = nil
	summary.ReturnRefs = nil
	summary.ParameterCount = f.ParamCount
	summary.ParameterDefaults = append([]string(nil), f.ParamDefaults...)
	summary.ParameterOptional = append([]bool(nil), f.ParamOptional...)
	summary.ReturnPure = candidate.literalPure || candidate.parameterPure
	for index := range f.ParamNames {
		if formalGlobalName(f, index, globals, policy) != "" {
			summary.ReturnPure = false
			break
		}
	}
	summary.ReturnDeps = flowcall.ReturnDependencySet{}
	if candidate.hasReturn {
		summary.ReturnValue = candidate.returnValue
	}
	if value := candidate.canonicalReturn; value.Tracked() {
		summary.ReturnExpression = value.Text
		summary.ReturnExpr = value.Expression
		summary.ReturnParams = append([]string(nil), formalTargets(f, policy)...)
		summary.ReturnRefs = append([]bool(nil), f.ParamRefs...)
		summary.ReturnDeps.Formals = floweval.ReturnFormalDependenciesWithRefs(
			value.Expression, formalTargets(f, policy), f.ParamRefs, policy,
		)
		summary.ReturnDeps.Globals = floweval.ReturnGlobalDependencies(
			value.Expression, f.ParamNames, globals, policy,
		)
		summary.ReturnDeps.GlobalElements = floweval.ReturnGlobalElementDependencies(
			value.Expression, f.ParamNames, globals, policy,
		)
	}
	if unsafe {
		summary.ReturnValue = flowvalue.Unknown()
		summary.ReturnExpression = ""
		summary.ReturnExpr = flowir.ExprRef{}
		summary.ReturnParams = nil
		summary.ReturnRefs = nil
		summary.ReturnPure = false
		summary.ReturnDeps = flowcall.ReturnDependencySet{}
	}
	return summary
}
