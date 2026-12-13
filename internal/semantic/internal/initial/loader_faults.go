package initial

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/literal"
)

// loaderCallHasEagerLiteralFault reports faults raised before later arguments
// are evaluated by a loader-time builtin. Callers use this to stop replaying
// side effects after a known native failure.
func loaderCallHasEagerLiteralFault(name string, reader expr.Reader, args []model.ExprID) bool {
	switch name {
	case "STRCOUNT", "REGEXPMATCH", "REPLACE":
		if len(args) < 2 {
			return false
		}
		if name == "REPLACE" && len(args) == 4 {
			mode, known := loaderPureInteger(reader, args[3])
			if !known || int32(mode) == 2 {
				return false
			}
		}
		pattern, ok := reader.Expr(args[1])
		return ok && pattern.Kind == model.ExprString && !pattern.FormattedDynamic() && literal.RegexInvalid(reader.Symbol(pattern.Symbol()))
	case "CONVERT":
		if len(args) < 2 {
			return false
		}
		value, ok := loaderPureInteger(reader, args[1])
		if !ok {
			return false
		}
		switch value {
		case 2, 8, 10, 16:
			return false
		default:
			return true
		}
	default:
		return false
	}
}

func loaderCallInputMaySkip(name string, reader expr.Reader, args []model.ExprID, index int) bool {
	if loaderCallInputDefinitelySkips(name, reader, args, index) {
		return true
	}
	if len(args) >= 2 && (name == "REGEXPMATCH" && index >= 2 || name == "REPLACE" && index == 2) {
		if name == "REPLACE" && len(args) == 4 {
			if mode, known := loaderPureInteger(reader, args[3]); known && int32(mode) == 2 {
				return false
			}
		}
		pattern, ok := reader.Expr(args[1])
		return !ok || pattern.Kind != model.ExprString || pattern.FormattedDynamic() || literal.RegexInvalid(reader.Symbol(pattern.Symbol()))
	}
	if index != 0 || len(args) < 2 {
		return false
	}
	switch name {
	case "CONVERT":
		_, known := loaderPureInteger(reader, args[1])
		return !known
	case "STRCOUNT":
		node, ok := reader.Expr(args[1])
		if !ok || node.Kind != model.ExprString || node.FormattedDynamic() {
			return true
		}
		return false
	default:
		return false
	}
}

func loaderCallInputDefinitelySkips(name string, reader expr.Reader, args []model.ExprID, index int) bool {
	if name != "HTML_STRINGLINES" || index != 1 || len(args) < 2 {
		return false
	}
	node, ok := reader.Expr(args[0])
	return ok && node.Kind == model.ExprString && !node.FormattedDynamic() && reader.Symbol(node.Symbol()) == ""
}

func loaderCallInputNeedsUnknown(name string, reader expr.Reader, args []model.ExprID, index int) bool {
	return name == "HTML_STRINGLINES" && index == 1 && !loaderCallInputDefinitelySkips(name, reader, args, index)
}

func (e *Engine) loaderMetadataReevaluationRisk(functionName, name string, reader expr.Reader, args []model.ExprID) bool {
	if name != "GETNUM" && name != "ERDNAME" {
		return false
	}
	for _, arg := range args {
		if e.loaderMetadataNestedMutation(functionName, reader, arg) {
			return true
		}
	}
	return false
}

func (e *Engine) loaderMetadataNestedMutation(functionName string, reader expr.Reader, id model.ExprID) bool {
	node, ok := reader.Expr(id)
	if !ok {
		return false
	}
	if node.Kind == model.ExprCall {
		name := e.host.Policy().Function(reader.Symbol(node.Symbol()))
		if name == "GETNUM" || name == "ERDNAME" {
			targets, all := e.loaderMutationTargets(functionName, reader, id)
			return all || len(targets) != 0
		}
	}
	for _, child := range expressionChildren(reader, node) {
		if e.loaderMetadataNestedMutation(functionName, reader, child) {
			return true
		}
	}
	return false
}

func loaderRegexPatternIndex(name string, args []model.ExprID) (int, bool) {
	if len(args) < 2 {
		return 0, false
	}
	switch name {
	case "REGEXPMATCH", "REPLACE":
		return 1, true
	default:
		return 0, false
	}
}

func loaderPureInteger(reader expr.Reader, id model.ExprID) (int, bool) {
	return loaderPureIntegerCached(reader, id, make(map[model.ExprID]pureInteger))
}

type pureInteger struct {
	value int
	known bool
}

func loaderPureIntegerCached(reader expr.Reader, id model.ExprID, cache map[model.ExprID]pureInteger) (int, bool) {
	if result, ok := cache[id]; ok {
		return result.value, result.known
	}
	value, known := evaluatePureInteger(reader, id, cache)
	cache[id] = pureInteger{value, known}
	return value, known
}

func evaluatePureInteger(reader expr.Reader, id model.ExprID, cache map[model.ExprID]pureInteger) (int, bool) {
	node, ok := reader.Expr(id)
	if !ok {
		return 0, false
	}
	switch node.Kind {
	case model.ExprInteger:
		return node.Integer(), true
	case model.ExprUnary:
		symbol := reader.Symbol(node.Symbol())
		switch symbol {
		case "+", "-", "!", "~":
		default:
			return 0, false
		}
		value, known := loaderPureIntegerCached(reader, node.Left, cache)
		if !known {
			return 0, false
		}
		switch symbol {
		case "+":
			return value, true
		case "-":
			if value != expr.MinInteger() {
				return -value, true
			}
		case "!":
			return expr.Bool(value == 0), true
		case "~":
			return ^value, true
		}
	case model.ExprBinary:
		left, leftKnown := loaderPureIntegerCached(reader, node.Left, cache)
		if !leftKnown {
			return 0, false
		}
		right, rightKnown := loaderPureIntegerCached(reader, node.Right, cache)
		if !rightKnown {
			return 0, false
		}
		op := reader.Symbol(node.Symbol())
		if value, short := contracts.ShortCircuit(op, left, true); short {
			return value, true
		}
		return expr.Binary(op, left, right)
	}
	return 0, false
}
