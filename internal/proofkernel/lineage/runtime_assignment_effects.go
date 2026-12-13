package lineage

import "strings"

func RuntimeAssignmentMayMutate(source string, names NamePolicy, syntax SyntaxPolicy) bool {
	left, right, operator, assignment := summarySourceAssignmentParts(source)
	if !assignment {
		return false
	}
	targetMutates := false
	targetParsed := withSourceExpressionNamePolicy(left, names, syntax, func(expression summaryExprRef) bool {
		targetMutates = sourceExpressionHasMutation(expression) || len(sourceCallNames(left)) != 0
		return true
	})
	if !targetParsed || targetMutates {
		return true
	}
	if operator == "++" || operator == "--" {
		return false
	}
	if strings.TrimSpace(right) == "" {
		return true
	}
	mutates := false
	parsed := withSourceExpressionNamePolicy(right, names, syntax, func(expression summaryExprRef) bool {
		mutates = sourceExpressionHasMutation(expression)
		return true
	})
	return !parsed || mutates
}

func RuntimeSimpleFormCall(source string, names NamePolicy, policy SyntaxPolicy) bool {
	command, operands := sourceCommandWithPolicy(source, policy)
	switch command {
	case "CALLFORM", "CALLFORMF", "JUMPFORM", "TRYCALLFORM", "TRYCALLFORMF", "TRYJUMPFORM", "TRYCCALLFORM", "TRYCCALLFORMF", "TRYCJUMPFORM":
	default:
		return false
	}
	arguments, ok := runtimeMutationArguments(operands)
	if !ok || len(arguments) == 0 {
		return false
	}
	value := arguments[0]
	if len(value) < 3 || value[0] != '%' || value[len(value)-1] != '%' {
		return false
	}
	if !withSourceExpressionNamePolicy(value[1:len(value)-1], names, policy, func(expression summaryExprRef) bool {
		return expression.node().kind == sourceIdentifier
	}) {
		return false
	}
	for _, argument := range arguments[1:] {
		if len(sourceCallNames(argument)) != 0 || !withSourceExpressionNamePolicy(argument, names, policy, func(expression summaryExprRef) bool {
			return !sourceExpressionHasMutation(expression)
		}) {
			return false
		}
	}
	return true
}
