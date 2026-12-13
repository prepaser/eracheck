package engine

import (
	"slices"
	"strconv"
	"strings"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func summaryRefIndexFormalOffset(expression summaryExprRef, parameters []string, refs []bool, policies ...policy2.NamePolicy) (int, int, bool) {
	var policy policy2.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if !expression.valid() {
		return -1, 0, false
	}
	node := expression.node()
	if index, ok := summaryRefIndexFormalSlot(expression, parameters, refs, policy); ok {
		return index, 0, true
	}
	if node.kind != sourceBinary || expression.symbol() != "+" && expression.symbol() != "-" {
		return -1, 0, false
	}
	left, right := expression.child(node.left), expression.child(node.right)
	if index, ok := summaryRefIndexFormalSlot(left, parameters, refs, policy); ok {
		value, constant := evalCompactSourceConstant(right)
		if !constant || !value.Constant() || value.Kind != value2.IntegerValue {
			return -1, 0, false
		}
		offset := value.Min
		if expression.symbol() == "-" {
			if offset == minInt() {
				return -1, 0, false
			}
			offset = -offset
		}
		return index, offset, true
	}
	if expression.symbol() != "+" {
		return -1, 0, false
	}
	if index, ok := summaryRefIndexFormalSlot(right, parameters, refs, policy); ok {
		value, constant := evalCompactSourceConstant(left)
		if !constant || !value.Constant() || value.Kind != value2.IntegerValue {
			return -1, 0, false
		}
		return index, value.Min, true
	}
	return -1, 0, false
}

func summaryRefIndexFormalSlot(expression summaryExprRef, parameters []string, refs []bool, policies ...policy2.NamePolicy) (int, bool) {
	if !expression.valid() {
		return -1, false
	}
	policy := defaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	target, ok := policy.Normalize(policy2.NameVariables, expression.symbol())
	if !ok || target == "" {
		return -1, false
	}
	node := expression.node()
	switch node.kind {
	case sourceIdentifier:
	case sourceArray:
		if node.count != 1 || expression.arg(0).node().kind != sourceInteger || expression.arg(0).node().value < 0 {
			return -1, false
		}
		target += ":" + strconv.Itoa(expression.arg(0).node().value)
	default:
		return -1, false
	}
	index := summaryParameterIndex(parameters, target, policies...)
	return index, index >= 0 && index < len(refs) && !refs[index]
}

func summaryRefIndexCallAllowed(state summaryState, call summaryExprRef, syntaxes ...policy2.SyntaxPolicy) bool {
	if !call.valid() || call.node().kind != sourceCall || !summaryCallArity(call.node().count, state, syntaxes...) {
		return false
	}
	refs := 0
	for index := 0; index < int(call.node().count); index++ {
		if index < len(state.refParameters) && state.refParameters[index] {
			refs++
			continue
		}
		if index >= len(state.parameterKinds) || state.parameterKinds[index] != value2.IntegerValue {
			return false
		}
		if _, _, ok := summaryRefIndexActualEncoding(call.arg(index)); !ok {
			return false
		}
	}
	for index := int(call.node().count); index < len(state.parameters); index++ {
		if index >= len(state.refParameters) || state.refParameters[index] {
			return false
		}
		if index >= len(state.parameterDefaults) || state.parameterDefaults[index] == "" {
			return false
		}
		syntax := defaultSyntaxPolicy()
		if len(syntaxes) > 0 {
			syntax = syntaxes[0]
		}
		if !withSourceExpressionNamePolicy(state.parameterDefaults[index], state.namePolicy, syntax, func(expression summaryExprRef) bool {
			value, ok := evalCompactSourceConstant(expression)
			return ok && value.Constant() && value.Kind == value2.IntegerValue
		}) {
			return false
		}
	}
	return refs == 1
}

func summaryRefIndexActualEncoding(expression summaryExprRef) (string, map[string]bool, bool) {
	if !expression.valid() {
		return "", nil, false
	}
	node := expression.node()
	if node.kind == sourceInteger || node.kind == sourceIdentifier {
		return summaryIndexExpressionEncoding(expression)
	}
	if node.kind != sourceArray || node.count < 1 || node.count > 2 {
		return "", nil, false
	}
	name, ok := expression.arena.policy.Normalize(policy2.NameVariables, expression.symbol())
	if !ok || name == "" || strings.HasPrefix(name, "$") {
		return "", nil, false
	}
	functionName, functionOK := expression.arena.policy.Normalize(policy2.NameFunctions, expression.symbol())
	if !functionOK {
		return "", nil, false
	}
	if _, method := verifierMethodContractAnyRuntime(functionName, int(node.count)); method {
		return "", nil, false
	}
	fact := runtimeFactArrayPrefix + name
	for index := range int(node.count) {
		coordinate := expression.arg(index).node()
		if coordinate.kind != sourceInteger || coordinate.value < 0 {
			return "", nil, false
		}
		fact += ":" + strconv.Itoa(coordinate.value)
	}
	return "n" + strconv.Itoa(len(fact)) + ":" + fact + ";", map[string]bool{fact: true}, true
}

func validSummaryRefDeclarations(function SummaryFunction) bool {
	if !slices.Contains(function.RefParameters, true) {
		return true
	}
	for _, source := range function.Declarations {
		_, rest := sourceCommand(strings.TrimSpace(source))
		parts, ok := sourceSplitTopLevel(rest)
		if !ok || len(parts) == 0 {
			return false
		}
		fields := strings.Fields(key(parts[0]))
		if len(fields) < 2 || !slices.Contains(fields[:len(fields)-1], "REF") {
			continue
		}
		for _, dimension := range parts[1:] {
			if strings.TrimSpace(dimension) == "" {
				continue
			}
			size, err := strconv.Atoi(strings.TrimSpace(dimension))
			if err != nil || size != 0 {
				return false
			}
		}
	}
	return true
}

func summaryArrayParameterIndexIn(targets []string, refs []bool, target string, policies ...policy2.NamePolicy) int {
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	if index := summaryParameterIndex(targets, target, policy); index >= 0 {
		return index
	}
	base := target
	if separator := strings.IndexByte(base, ':'); separator >= 0 {
		base = base[:separator]
	}
	base = keyWithPolicy(base, policy, policy2.NameVariables)
	index := -1
	for candidate, formal := range targets {
		formalBase := formal
		if separator := strings.IndexByte(formalBase, ':'); separator >= 0 {
			formalBase = formalBase[:separator]
		}
		if keyWithPolicy(formalBase, policy, policy2.NameVariables) != base || candidate >= len(refs) || !refs[candidate] {
			continue
		}
		if index >= 0 {
			return -1
		}
		index = candidate
	}
	return index
}
