package certificate

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strconv"
	"strings"
)

func SummaryDefaultValue(source string) (flowvalue.Value, bool) {
	arena, id, ok := flowir.ParseScratchExpr(source)
	if !ok {
		return flowvalue.Unknown(), false
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprString {
		return flowvalue.StringConstant(arena.SymbolValue(node.Symbol())), true
	}
	value, ok := flowir.EvalConstID(&arena, id, nil)
	return flowvalue.Constant(value), ok
}

func ResolveSummarySourceFact(fact string, state flowstate.Reader) (string, bool) {
	if !strings.HasPrefix(fact, flowvalue.AbstractArrayPrefix) {
		return fact, true
	}
	parts := strings.Split(strings.TrimPrefix(fact, flowvalue.AbstractArrayPrefix), ":")
	if len(parts) == 0 || parts[0] == "" {
		return "", false
	}
	resolved := flowvalue.AbstractArrayPrefix + parts[0]
	for index := 1; index < len(parts); index++ {
		if parts[index] != "$INDEX" {
			if parts[index] == summaryIndexExpressionMarker {
				if state == nil || index+1 >= len(parts) || parts[index+1] == "" {
					return "", false
				}
				value, _, ok := ResolveSummaryIndexExpression(parts[index+1], state)
				if !ok {
					return "", false
				}
				resolved += ":" + strconv.Itoa(value)
				index++
				continue
			}
			if parts[index] == "" {
				return "", false
			}
			resolved += ":" + parts[index]
			continue
		}
		if state == nil || index+1 >= len(parts) || parts[index+1] == "" {
			return "", false
		}
		name := parts[index+1]
		value, found := state.LookupFact(flowstate.NewFactKey(name))
		if !found || !value.IsConstant() || value.Min < 0 {
			return "", false
		}
		resolved += ":" + strconv.Itoa(value.Min)
		index++
	}
	return resolved, true
}
