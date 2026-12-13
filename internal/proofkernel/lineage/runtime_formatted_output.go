package lineage

import (
	"strconv"
	"strings"
)

func runtimeFormattedOutputConflict(w RuntimeStatementPreservationWitness, fact, name string, call summaryExprRef) (bool, bool) {
	if conflict, handled := runtimeImplicitOutputConflict(w, fact, name, false); handled {
		return conflict, true
	}
	if name == "MAP_GETKEYS" {
		return runtimeFormattedMapOutputConflict(w, fact, call), true
	}
	if !runtimeHasBuiltinOutput(name) {
		return false, false
	}
	args := make([]string, int(call.node().count))
	for i := range args {
		text, ok := runtimeFormattedArgument(call.arg(i))
		if !ok {
			if runtimeFormattedOutputArgument(name, len(args), i) {
				return true, true
			}
			text = "__FORMATTED_UNKNOWN"
		}
		args[i] = text
	}
	return runtimeBuiltinOutputConflict(w, fact, name, strings.Join(args, ",")), true
}

func runtimeFormattedOutputArgument(name string, count, index int) bool {
	switch name {
	case "DT_TOXML", "DT_COLUMN_NAMES":
		return count == 2 && index == 1
	case "DT_SELECT", "ENUMFILES":
		return count == 4 && index == 3
	case "XML_GET", "XML_GET_BYNAME":
		return count >= 3 && index == 2
	case "REGEXPMATCH":
		return count == 4 && (index == 2 || index == 3)
	default:
		return count == 2 && index == 1
	}
}

func runtimeFormattedArgument(expr summaryExprRef) (string, bool) {
	if !expr.valid() {
		return "", false
	}
	node := expr.node()
	switch node.kind {
	case sourceInteger:
		return strconv.Itoa(node.value), true
	case sourceString:
		text := expr.symbol()
		if strings.ContainsAny(text, "\\\"\r\n") {
			return "", false
		}
		return `"` + text + `"`, true
	case sourceIdentifier:
		return expr.symbol(), true
	case sourceArray:
		var name strings.Builder
		name.WriteString(expr.symbol())
		for i := range int(node.count) {
			part, ok := runtimeFormattedArgument(expr.arg(i))
			if !ok {
				return "", false
			}
			name.WriteString(":" + part)
		}
		return name.String(), true
	default:
		value, ok := evalCompactSourceConstant(expr)
		if ok && value.Constant() && value.Kind == IntegerValue {
			return strconv.Itoa(value.Min), true
		}
	}
	return "", false
}

func runtimeFormattedMapOutputConflict(w RuntimeStatementPreservationWitness, fact string, call summaryExprRef) bool {
	count := int(call.node().count)
	if count < 2 {
		return false
	}
	flag, known := evalCompactSourceConstant(call.arg(count - 1))
	if known && flag.Constant() && flag.Kind == IntegerValue && flag.Min == 0 {
		return false
	}
	if runtimeSystemOutputOverlaps(w, fact, "RESULT", "0", false) {
		return true
	}
	if count == 2 {
		return runtimeSystemOutputOverlaps(w, fact, "RESULTS", "", true)
	}
	if count != 3 {
		return true
	}
	text, ok := runtimeFormattedArgument(call.arg(1))
	if !ok {
		return true
	}
	target, ok := runtimeStatementTargetWithPolicy(text, w.NamePolicy, w.SyntaxPolicy)
	if !ok {
		return true
	}
	target.array, target.exact = false, ""
	if isString, known := runtimeOutputFactString(w, runtimeOutputFactBase(fact)); known && !isString {
		return false
	}
	return runtimeForTargetOverlaps(fact, target, w.Authority, w.FunctionOwner, w.functionIdentity, w.Declarations, w.NamePolicy, w.SyntaxPolicy)
}

func runtimeOutputFactBase(fact string) string {
	if base, ok := runtimeFactArrayBase(fact); ok {
		return base
	}
	return fact
}
