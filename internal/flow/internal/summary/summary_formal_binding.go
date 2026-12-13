package summary

import (
	model "github.com/prepaser/eracheck/internal/model"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"fmt"
	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func formalTargets(f flowir.Function, policies ...pkpolicy.NamePolicy) []string {
	if len(f.ParamTargets) == len(f.ParamNames) {
		return append([]string(nil), f.ParamTargets...)
	}
	out := make([]string, len(f.ParamNames))
	for i, name := range f.ParamNames {
		out[i] = flowir.FormalTargetForName(name, policies...)
	}
	return out
}

func validFormalTargets(f flowir.Function) bool {
	targets := formalTargets(f)
	seen := map[string]bool{}
	for _, target := range targets {
		if target == "" || seen[target] {
			return false
		}
		seen[target] = true
	}
	return true
}

func summaryExpressionSafeLookupFormal(
	arena *flowir.Arena, id model.ExprID, params map[string]bool, pure func(string) bool, allowString bool, indexedRefs map[string]bool, policies ...pkpolicy.NamePolicy,
) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	policy := arena.ArenaPolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	switch node.Kind {
	case model.ExprInteger:
		return true
	case model.ExprString:
		return allowString
	case model.ExprName:
		name := flowir.StateName(policy, pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()))
		return params[name] || params[flowir.FormalTargetForName(name, policy)]
	case model.ExprUnary:
		return summaryExpressionSafeLookupFormal(arena, node.Left, params, pure, allowString, indexedRefs, policy)
	case model.ExprBinary:
		return summaryExpressionSafeLookupFormal(arena, node.Left, params, pure, allowString, indexedRefs, policy) &&
			summaryExpressionSafeLookupFormal(arena, node.Right, params, pure, allowString, indexedRefs, policy)
	case model.ExprConditional:
		return summaryExpressionSafeLookupFormal(arena, node.Left, params, pure, allowString, indexedRefs, policy) &&
			summaryExpressionSafeLookupFormal(arena, node.Right, params, pure, allowString, indexedRefs, policy) &&
			summaryExpressionSafeLookupFormal(arena, node.Third, params, pure, allowString, indexedRefs, policy)
	case model.ExprCall:
		name := flowir.Key(arena.SymbolValue(node.Symbol()))
		if !floweval.PureAbstractBuiltin(name) && !pure(name) {
			return false
		}
		for i := range int(node.Count) {
			if !summaryExpressionSafeLookupFormal(arena, arena.ArgumentAt(int(node.Left)+i), params, pure, allowString, indexedRefs, policy) {
				return false
			}
		}
		return true
	case model.ExprArray:
		base := flowir.StateName(policy, pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()))
		var suffix strings.Builder
		constant := true
		for i := range int(node.Count) {
			value, ok := flowir.EvalConstID(arena, arena.ArgumentAt(int(node.Left)+i), nil)
			if !ok {
				if !indexedRefs[base] {
					return false
				}
				constant = false
				break
			}
			suffix.WriteByte(':')
			suffix.WriteString(fmt.Sprint(value))
		}
		if constant && !params[base+suffix.String()] && !params[flowvalue.AbstractArrayPrefix+base] {
			return false
		}
		for i := range int(node.Count) {
			if !summaryExpressionSafeLookupFormal(arena, arena.ArgumentAt(int(node.Left)+i), params, pure, allowString, indexedRefs, policy) {
				return false
			}
		}
		return true
	}
	return false
}
