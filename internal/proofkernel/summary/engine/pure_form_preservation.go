package engine

import (
	"strings"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/gate"
)

func summarySourceLiteralFormCalls(function SummaryFunction) bool {
	_, ok := summarySourceLiteralFormCallTargets(function)
	return ok
}

func summarySourceLiteralFormCallTargets(function SummaryFunction) ([]string, bool) {
	if !function.StringReturn || len(function.CFG.Nodes) == 0 {
		return nil, false
	}
	var returnSource string
	functionType, returned := false, false
	for _, raw := range function.CFG.Nodes {
		text := strings.TrimSpace(raw.Source)
		if text == "" || strings.HasPrefix(text, ";") || strings.HasPrefix(text, "@") {
			continue
		}
		command, operand := sourceCommandWithPolicy(text, function.SyntaxPolicy)
		switch command {
		case "#FUNCTIONS":
			if functionType || returned || strings.TrimSpace(operand) != "" {
				return nil, false
			}
			functionType = true
		case "RETURNF":
			if returned || !functionType || strings.TrimSpace(operand) == "" {
				return nil, false
			}
			returned, returnSource = true, operand
		default:
			return nil, false
		}
	}
	if !functionType || !returned || !strings.Contains(returnSource, "%") {
		return nil, false
	}
	fragments, ok := summaryGuardedSafeFormatExpressions(returnSource)
	if !ok || len(fragments) == 0 {
		return nil, false
	}
	claimed := map[string]int{}
	var names []string
	for _, calls := range function.Calls {
		for _, call := range calls {
			name, valid := function.NamePolicy.Normalize(policy2.NameFunctions, call.Target)
			if !valid || name == "" || call.Optional || call.Tail {
				return nil, false
			}
			claimed[name]++
		}
	}
	found := map[string]int{}
	arena := &summaryExprArena{policy: function.NamePolicy}
	for _, fragment := range fragments {
		if sourceContainsEvaluatedFormat(fragment) {
			return nil, false
		}
		expression, parsed := parseSummaryExpressionWithPolicies(arena, strings.TrimSpace(fragment), function.NamePolicy, policy2.SyntaxPolicy{})
		if !parsed || !summaryPureFormExpression(expression, function, found) {
			return nil, false
		}
	}
	if len(found) != len(claimed) {
		return nil, false
	}
	for name, count := range found {
		if claimed[name] != count {
			return nil, false
		}
		for i := 0; i < count; i++ {
			names = append(names, name)
		}
	}
	return names, true
}

func summarySourceLiteralFormPure(function SummaryFunction, states map[string]summaryState, functions map[string]SummaryFunction, visiting map[string]bool) bool {
	if !function.StringReturn || !verifySummarySignature(function) {
		return false
	}
	name := keyWithPolicy(function.Name, function.NamePolicy, policy2.NameFunctions)
	if name == "" || visiting[name] {
		return false
	}
	visiting[name] = true
	defer delete(visiting, name)
	called, ok := summarySourceLiteralFormCallTargets(function)
	if ok {
		for _, target := range called {
			callee, exists := functions[target]
			if !exists || !summarySourceLiteralFormPure(callee, states, functions, visiting) {
				return false
			}
		}
		return true
	}
	if summarySourcePlainPureReturn(function) {
		return true
	}
	state, known := states[name]
	return known && state.mayReturn && state.pure && state.effects == 0 && state.unknown == 0 && state.writes == 0 && len(state.mutations) == 0
}

func summarySourcePlainPureReturn(function SummaryFunction) bool {
	if !function.StringReturn || !verifySummarySignature(function) || len(function.CFG.Nodes) == 0 {
		return false
	}
	functionType, returned := false, false
	var returnSource string
	for _, raw := range function.CFG.Nodes {
		text := strings.TrimSpace(raw.Source)
		if text == "" || strings.HasPrefix(text, ";") || strings.HasPrefix(text, "@") {
			continue
		}
		command, operand := sourceCommandWithPolicy(text, function.SyntaxPolicy)
		switch command {
		case "#FUNCTIONS":
			if functionType || returned || strings.TrimSpace(operand) != "" {
				return false
			}
			functionType = true
		case "RETURNF":
			if returned || !functionType || strings.TrimSpace(operand) == "" {
				return false
			}
			returned, returnSource = true, operand
		default:
			return false
		}
	}
	if !functionType || !returned || strings.Contains(returnSource, "%") || strings.Contains(returnSource, "{") {
		return false
	}
	arena := &summaryExprArena{policy: function.NamePolicy}
	expression, ok := parseSummaryExpressionWithPolicies(arena, strings.TrimSpace(returnSource), function.NamePolicy, policy2.SyntaxPolicy{})
	if !ok {
		return false
	}
	found := map[string]int{}
	return summaryPureFormExpression(expression, function, found) && len(found) == 0
}

func summaryPureFormExpression(expression summaryExprRef, function SummaryFunction, found map[string]int) bool {
	return gate.PureFormExpression(expression.syntaxRef(), summaryFunctionParameterTargets(function), function.NamePolicy, found)
}

func summaryGuardedSafeFormatExpressions(source string) ([]string, bool) {
	return gate.GuardedSafeFormatExpressions(source)
}

func sourceContainsEvaluatedFormat(source string) bool {
	return gate.ContainsEvaluatedFormat(source)
}
