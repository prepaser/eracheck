package ir

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"

	"github.com/prepaser/eracheck/internal/model"
)

func TrimSourceSpace(source string) string {
	return model.TrimSyntaxSpace(source, model.DefaultSyntaxPolicy())
}

func SplitArguments(s string) []string {
	var args []string
	cursor := NewTopLevelCursor(s)
	for {
		value, ok := cursor.Next()
		if !ok {
			break
		}
		args = append(args, value)
	}
	if strings.HasSuffix(TrimSourceSpace(s), ",") && len(args) > 0 && TrimSourceSpace(args[len(args)-1]) == "" {
		args = args[:len(args)-1]
	}
	return args
}

func ExpressionIDHasCall(arena *Arena, id model.ExprID, target string) bool {
	return HasCall(arena, id, target)
}

func MatchingParen(s string) int {
	depth := 0
	quoted := false
	for i := 0; i < len(s); i++ {
		c := rune(s[i])
		if quoted && c == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if c == '"' {
			quoted = !quoted
			continue
		}
		if quoted {
			continue
		}
		if c == '(' {
			depth++
		}
		if c == ')' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

type topLevelCursor struct {
	cursor model.TopLevelCursor
}

func NewTopLevelCursor(source string) topLevelCursor {
	return topLevelCursor{cursor: model.NewTopLevelCursor(source)}
}

func (c *topLevelCursor) Next() (string, bool) {
	value, _, _, ok := c.cursor.Next()
	return value, ok
}

func EagerArgumentCount(st SyntaxStatement, spec contracts.BuiltinSpec) int {
	if !contracts.HasGraphicsGuards(st.Command) {
		return spec.EagerArguments
	}
	args := SplitArguments(st.Operands)
	guards, bufferFrom := contracts.GraphicsGuards(st.Command, len(args), true)
	if len(guards) == 0 {
		return spec.EagerArguments
	}
	for _, g := range guards {
		if g.Index+1 >= len(args) {
			break
		}
		v, ok := EvalConstExpr(args[g.Index], nil)
		if !ok || int64(v) < g.Min || int64(v) > g.Max || g.Nonzero && v == 0 {
			return g.Index + 1
		}
	}
	if bufferFrom != 0 {
		return min(len(args), bufferFrom)
	}
	return len(args)
}

func WalkEvaluatedPrefix(st SyntaxStatement, count int, visit func(string) bool) {
	cursor := NewTopLevelCursor(st.Operands)
	for range count {
		arg, ok := cursor.Next()
		if !ok || !visit(arg) {
			return
		}
	}
}

func WalkTopLevelArguments(source string, visit func(string) bool) {
	cursor := NewTopLevelCursor(source)
	for {
		arg, ok := cursor.Next()
		if !ok || !visit(arg) {
			return
		}
	}
}

func PrintValueCommand(cmd string) bool {
	contract := contracts.ExecutionFor(cmd)
	return !contract.DebugOnly && contract.Operation == contracts.OpPrintValue
}

func PrintStringExpressionCommand(cmd string) bool {
	contract := contracts.ExecutionFor(cmd)
	return !contract.DebugOnly && (contract.Operation == contracts.OpPrintString || contract.Operation == contracts.OpPrintForms)
}

func PrintFormStringCommand(cmd string) bool {
	contract := contracts.ExecutionFor(cmd)
	return !contract.DebugOnly && contract.Operation == contracts.OpPrintForms
}
func EvalOperandConst(operand OperandIR, constants map[string]int) (int, bool) {
	if !operand.Parsed {
		return 0, false
	}
	return EvalConstID(operand.Arena, operand.Expression, constants)
}
