package flow

import (
	"strings"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func orderedCondition(src preprocessedSourceLine, constants map[string]int) int {
	operand := src.ir.CachedExpression()
	if operand.Parsed {
		if value, ok := flowir.EvalConstID(operand.Arena, operand.Expression, constants); ok {
			return value
		}
		return -1
	}
	if strings.TrimSpace(src.St.Operands) == "" {
		switch src.St.Command {
		case "IF", "ELSEIF", "SIF", "WHILE", "REPEAT", "LOOP":
			return 0
		}
	}
	return -1
}
