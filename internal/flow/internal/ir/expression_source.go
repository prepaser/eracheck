package ir

import (
	model "github.com/prepaser/eracheck/internal/model"

	"strconv"
	"strings"
)

type ExprRef struct {
	Arena *Arena       `json:"-"`
	ID    model.ExprID `json:"-"`
}

var expressionStringEscapes = strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "\n", "\\n", "\t", "\\t")

func QuoteExpressionString(value string) string {
	return "\"" + expressionStringEscapes.Replace(value) + "\""
}

func ExpressionSourceID(arena *Arena, id model.ExprID) string {
	if arena == nil || !arena.Contains(id) {
		return ""
	}
	node := arena.NodeAt(id)
	symbol := func() string { return arena.SymbolValue(node.Symbol()) }
	switch node.Kind {
	case model.ExprInteger:
		return strconv.Itoa(node.Integer())
	case model.ExprString:
		if node.Formatted() {
			if node.FormattedSource() == 0 {
				if !node.FormattedDynamic() && symbol() == "" {
					return `@""`
				}
				return ""
			}
			return `@"` + arena.SymbolValue(node.FormattedSource()) + `"`
		}
		return QuoteExpressionString(symbol())
	case model.ExprName:
		return symbol()
	case model.ExprUnary:
		op := symbol()
		if op == "++" || op == "--" {
			return op + "(" + ExpressionSourceID(arena, node.Left) + ")"
		}
		if strings.HasSuffix(op, "post") {
			return ExpressionSourceID(arena, node.Left) + strings.TrimSuffix(op, "post")
		}
		return op + "(" + ExpressionSourceID(arena, node.Left) + ")"
	case model.ExprBinary:
		return "(" + ExpressionSourceID(arena, node.Left) + ")" + symbol() +
			"(" + ExpressionSourceID(arena, node.Right) + ")"
	case model.ExprConditional:
		return "(" + ExpressionSourceID(arena, node.Left) + ") ? (" +
			ExpressionSourceID(arena, node.Right) + ") # (" +
			ExpressionSourceID(arena, node.Third) + ")"
	case model.ExprCall:
		args := make([]string, node.Count)
		for i := range args {
			args[i] = ExpressionSourceID(arena, arena.ArgumentAt(int(node.Left)+i))
		}
		return symbol() + "(" + strings.Join(args, ",") + ")"
	case model.ExprArray:
		var source strings.Builder
		source.WriteString(symbol())
		for i := range int(node.Count) {
			source.WriteByte(':')
			index := arena.ArgumentAt(int(node.Left) + i)
			kind := arena.NodeAt(index).Kind
			grouped := kind == model.ExprArray || kind == model.ExprBinary || kind == model.ExprConditional
			if grouped {
				source.WriteByte('(')
			}
			source.WriteString(ExpressionSourceID(arena, index))
			if grouped {
				source.WriteByte(')')
			}
		}
		return source.String()
	}
	return ""
}
