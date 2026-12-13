package check

import (
	"unicode/utf16"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/literal"
)

func reductionPrefixBlockedInPhase(reader expr.Reader, id model.ExprID, resolve expr.Resolver, resolveSpec builtinSpecResolver, restructure bool, arrayFailure arrayReductionFailure) bool {
	node, ok := reader.Expr(id)
	if !ok {
		return false
	}
	visit := func(child model.ExprID) bool {
		return reductionPrefixBlockedInPhase(reader, child, resolve, resolveSpec, restructure, arrayFailure)
	}
	switch node.Kind {
	case model.ExprUnary:
		return visit(node.Left)
	case model.ExprBinary:
		if visit(node.Left) {
			return true
		}
		if !restructure {
			op := reader.Symbol(node.Symbol())
			left := expr.EvaluateID(reader, node.Left, nil, Key, resolve)
			if _, short := contracts.ShortCircuit(op, left.Value, left.Known); short {
				return false
			}
			if !left.Known && contracts.BinaryFor(op).Lazy {
				return false
			}
		}
		if visit(node.Right) {
			return true
		}
		if restructure && reader.Symbol(node.Symbol()) == "*" {
			stringID, countID := node.Left, node.Right
			stringNode, known := reader.Expr(stringID)
			if !known || stringNode.Kind != model.ExprString || stringNode.FormattedDynamic() {
				stringID, countID = countID, stringID
				stringNode, known = reader.Expr(stringID)
			}
			if known && stringNode.Kind == model.ExprString && !stringNode.FormattedDynamic() {
				count := expr.EvaluateID(reader, countID, nil, Key, resolve)
				if count.Known && count.Fault == "" && (count.Value < 0 || count.Value >= 10000) {
					return true
				}
			}
		}
		if op := reader.Symbol(node.Symbol()); op == "/" || op == "%" {
			left := expr.EvaluateID(reader, node.Left, nil, Key, resolve)
			right := expr.EvaluateID(reader, node.Right, nil, Key, resolve)
			return left.Known && right.Known && left.Fault == "" && right.Fault == "" && left.Value == expr.MinInteger() && right.Value == -1
		}
		return false
	case model.ExprConditional:
		if visit(node.Left) {
			return true
		}
		if !restructure {
			condition := expr.EvaluateID(reader, node.Left, nil, Key, resolve)
			if condition.Known {
				if condition.Value != 0 {
					return visit(node.Right)
				}
				return visit(node.Third)
			}
			return visit(node.Right) && visit(node.Third)
		}
		return visit(node.Right) || visit(node.Third)
	case model.ExprArray:
		for i, child := range reader.ExprArgs(node) {
			if visit(child) {
				return true
			}
			if restructure && arrayFailure != nil && arrayFailure(reader, node, i) != arrayReductionComplete {
				return true
			}
		}
		return restructure && arrayFailure != nil && arrayFailure(reader, node, -1) != arrayReductionComplete
	case model.ExprCall:
		name := reader.Symbol(node.Symbol())
		spec, known := divisionBuiltinSpec(name, resolveSpec)
		if !known {
			return false
		}
		args := reader.ExprArgs(node)
		if (spec.Name == "GETNUM" || spec.Name == "ERDNAME") && len(args) >= 2 {
			if reductionPrefixBlockedInPhase(reader, args[1], resolve, resolveSpec, restructure, arrayFailure) {
				return true
			}
			if len(args) > 2 {
				key, ok := reader.Expr(args[1])
				foldable := ok && key.Kind == model.ExprString && !key.FormattedDynamic()
				if spec.Name == "ERDNAME" {
					value := expr.EvaluateID(reader, args[1], nil, Key, resolve)
					foldable = value.Known && value.Fault == ""
				}
				if (!restructure || foldable) && reductionPrefixBlockedInPhase(reader, args[2], resolve, resolveSpec, false, arrayFailure) {
					return true
				}
			}
			return false
		}
		if !restructure {
			switch spec.Name {
			case "ABS", "SQRT", "CBRT", "LOG", "LOG10", "EXPONENT", "POWER", "GETBIT", "BARSTR", "UNICODE", "UNICODEBYTE", "STRCOUNT", "TOSTR", "MONEYSTR", "CONVERT", "COLOR_FROMRGB", "COLOR_FROMNAME", "ENCODETOUNI", "GETLINESTR", "GETCONFIG", "GETCONFIGS":
			default:
				return false
			}
		}
		reduced := args
		if restructure {
			switch spec.Name {
			case "GETNUM", "ERDNAME":
				if len(args) < 2 {
					return false
				}
				reduced = args[1:2]
			case "REPLACE":
				if len(args) == 4 {
					reduced = args[3:4]
				} else {
					reduced = nil
				}
			case "STRJOIN":
				if len(args) > 0 {
					reduced = args[1:]
				}
			}
		}
		for _, child := range reduced {
			if visit(child) {
				return true
			}
		}
		switch spec.Name {
		case "ABS", "SQRT", "CBRT", "LOG", "LOG10", "EXPONENT", "POWER", "GETBIT", "BARSTR", "UNICODE", "COLOR_FROMRGB":
			var values [3]int
			if len(args) > len(values) {
				return false
			}
			for i, arg := range args {
				value := expr.EvaluateID(reader, arg, nil, Key, resolve)
				if !value.Known || value.Fault != "" {
					return false
				}
				values[i] = value.Value
			}
			switch spec.Name {
			case "ABS":
				return len(args) == 1 && values[0] == expr.MinInteger()
			case "SQRT", "CBRT":
				return len(args) == 1 && values[0] < 0
			case "LOG", "LOG10":
				return len(args) == 1 && values[0] <= 0
			case "EXPONENT":
				return len(args) == 1 && values[0] >= 44
			case "POWER":
				return len(args) == 2 && methodPowerOverflows(values[0], values[1])
			case "GETBIT":
				return len(args) == 2 && (values[1] < 0 || values[1] > 63)
			case "BARSTR":
				return len(args) == 3 && (values[1] <= 0 || values[2] <= 0 || values[2] >= 100)
			case "UNICODE":
				return len(args) == 1 && (values[0] < 0 || values[0] > 0xffff)
			case "COLOR_FROMRGB":
				return len(args) == 3 && (values[0] < 0 || values[0] > 255 || values[1] < 0 || values[1] > 255 || values[2] < 0 || values[2] > 255)
			}
		}
		if len(args) > 0 && (spec.Name == "COLOR_FROMNAME" || spec.Name == "ENCODETOUNI" || spec.Name == "GETLINESTR" || spec.Name == "GETCONFIG" || spec.Name == "GETCONFIGS") {
			argument, ok := reader.Expr(args[0])
			if !ok || argument.Kind != model.ExprString || argument.FormattedDynamic() {
				return false
			}
			text := reader.Symbol(argument.Symbol())
			switch spec.Name {
			case "COLOR_FROMNAME":
				return len(args) == 1 && model.OrdinalIgnoreCaseFold(text) == "TRANSPARENT"
			case "GETLINESTR", "GETCONFIG", "GETCONFIGS":
				return len(args) == 1 && text == ""
			case "ENCODETOUNI":
				if len(args) != 2 || text == "" {
					return false
				}
				position := expr.EvaluateID(reader, args[1], nil, Key, resolve)
				if !position.Known || position.Fault != "" {
					return false
				}
				units := utf16.Encode([]rune(text))
				return position.Value < 0 || position.Value >= len(units) || units[position.Value] >= 0xdc00 && units[position.Value] <= 0xdfff
			}
		}
		if spec.Name == "UNICODEBYTE" && len(args) == 1 {
			value, known := reader.Expr(args[0])
			return known && value.Kind == model.ExprString && !value.FormattedDynamic() && reader.Symbol(value.Symbol()) == ""
		}
		if len(args) != 2 {
			return false
		}
		first, firstOK := reader.Expr(args[0])
		second, secondOK := reader.Expr(args[1])
		if !firstOK || !secondOK {
			return false
		}
		switch spec.Name {
		case "STRCOUNT":
			return first.Kind == model.ExprString && !first.FormattedDynamic() && second.Kind == model.ExprString && !second.FormattedDynamic() && literal.RegexInvalid(reader.Symbol(second.Symbol()))
		case "TOSTR", "MONEYSTR":
			value := expr.EvaluateID(reader, args[0], nil, Key, resolve)
			return value.Known && value.Fault == "" && second.Kind == model.ExprString && !second.FormattedDynamic() && literal.NumericFormatInvalid(reader.Symbol(second.Symbol()))
		case "CONVERT":
			value := expr.EvaluateID(reader, args[0], nil, Key, resolve)
			base := expr.EvaluateID(reader, args[1], nil, Key, resolve)
			return value.Known && value.Fault == "" && base.Known && base.Fault == "" && base.Value != 2 && base.Value != 8 && base.Value != 10 && base.Value != 16
		}
	}
	return false
}
