package ir

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"

	"math"
	"strings"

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
	if st.Command != "GCLEAR" && st.Command != "CBGSETBUTTONSPRITE" {
		return spec.EagerArguments
	}
	cursor := NewTopLevelCursor(st.Operands)
	first, _ := cursor.Next()
	value, known := EvalConstExpr(first, nil)
	if !known || value < 0 {
		return spec.EagerArguments
	}
	if st.Command == "GCLEAR" && int64(value) <= math.MaxInt32 {
		return 2
	}
	if st.Command == "CBGSETBUTTONSPRITE" && value <= 0xffffff {
		return 6
	}
	return spec.EagerArguments
}

func WalkEvaluatedPrefix(st SyntaxStatement, count int, visit func(string) bool) {
	cursor := NewTopLevelCursor(st.Operands)
	for i := 0; i < count; i++ {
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
