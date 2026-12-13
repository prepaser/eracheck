package lineage

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func callSiteCommand(command string) bool {
	switch command {
	case "CALL", "CALLF", "JUMP", "TRYCALL", "TRYCALLF", "TRYJUMP", "TRYCCALL", "TRYCJUMP",
		"CALLFORM", "CALLFORMF", "JUMPFORM", "TRYCALLFORM", "TRYCALLFORMF", "TRYCCALLFORM", "TRYCCALLFORMF", "TRYJUMPFORM", "TRYCJUMPFORM":
		return true
	default:
		return false
	}
}

func callSiteForm(command string) bool { return strings.Contains(command, "FORM") }
func callSiteExpressionPolicy(names NamePolicy) NamePolicy {
	names = names.Effective()
	names.Variables = policy.NameMatchExact
	return names
}

func parseCallSiteActualPartsWithPolicy(source string) ([]string, bool) {
	source = strings.TrimSpace(source)
	if source == "" {
		return nil, true
	}
	switch source[0] {
	case '(':
		end, ok := runtimeMutationClosingParen(source, 0)
		if !ok || strings.TrimSpace(source[end+1:]) != "" {
			return nil, false
		}
		source = source[1:end]
	case ',':
		source = source[1:]
	default:
		return nil, false
	}
	if strings.TrimSpace(source) == "" {
		return nil, true
	}
	return summarySourceOperandParts(source), true
}

func parseCallSiteActuals(source string) ([]CallSiteActual, bool) {
	return parseCallSiteActualsWithPolicy(source, NamePolicy{})
}

func parseCallSiteActualsWithPolicy(source string, names NamePolicy) ([]CallSiteActual, bool) {
	parts, ok := parseCallSiteActualPartsWithPolicy(source)
	if !ok {
		return nil, false
	}
	actuals := make([]CallSiteActual, len(parts))
	for i, part := range parts {
		actuals[i] = classifyCallSiteActualWithPolicy(part, names)
	}
	return actuals, true
}

func classifyCallSiteActualWithPolicy(source string, names NamePolicy) CallSiteActual {
	actual := CallSiteActual{Kind: CallSiteActualUnknown}
	withSourceExpressionNamePolicy(strings.TrimSpace(source), callSiteExpressionPolicy(names), SyntaxPolicy{}, func(expression summaryExprRef) bool {
		actual = classifyCallSiteExpressionWithPolicy(expression, names)
		return true
	})
	return actual
}

func classifyCallSiteExpressionWithPolicy(expression summaryExprRef, names NamePolicy) CallSiteActual {
	node := expression.node()
	switch node.kind {
	case sourceIdentifier:
		name, ok := callSiteVariableName(expression.symbol(), names)
		if !ok {
			return CallSiteActual{Kind: CallSiteActualUnknown}
		}
		return CallSiteActual{Kind: CallSiteActualName, Name: name}
	case sourceArray:
		return classifyCallSiteArrayWithPolicy(expression, names)
	default:
		return CallSiteActual{Kind: CallSiteActualInvalid}
	}
}

func classifyCallSiteArrayWithPolicy(expression summaryExprRef, names NamePolicy) CallSiteActual {
	name, ok := callSiteVariableName(expression.symbol(), names)
	if !ok {
		return CallSiteActual{Kind: CallSiteActualUnknown}
	}
	actual := CallSiteActual{Kind: CallSiteActualElement, Name: name}
	if expression.node().count == 0 {
		actual.Kind = CallSiteActualWholeArray
		return actual
	}
	actual.Suffix, actual.Exact = callSiteArraySuffix(expression)
	return actual
}

func callSiteVariableName(raw string, names NamePolicy) (string, bool) {
	if strings.Contains(raw, "@") {
		if name, ok := engine.LineageScopedLocalFactKey(raw, names); ok {
			return name, true
		}
	}
	return names.Normalize(NameVariables, raw)
}

func callSiteArraySuffix(expression summaryExprRef) (string, bool) {
	var suffix strings.Builder
	for index := range int(expression.node().count) {
		value, ok := evalCompactSourceConstant(expression.arg(index))
		if !ok || !value.Constant() {
			return "", false
		}
		suffix.WriteByte(':')
		suffix.WriteString(strconv.Itoa(value.Min))
	}
	return suffix.String(), true
}

func sameCallSiteActuals(left, right []CallSiteActual) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
