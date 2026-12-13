package cfg

import (
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func LiteralCaseRanges(clauses []flowir.CaseClauseIR) ([]CaseRange, bool) {
	var ranges []CaseRange
	for _, clause := range clauses {
		r, ok := LiteralCaseRange(clause)
		if !ok {
			return nil, false
		}
		ranges = append(ranges, r)
	}
	return ranges, len(ranges) > 0
}

func LiteralCaseRange(clause flowir.CaseClauseIR) (CaseRange, bool) {
	if clause.Raw == "" || clause.Comparison || len(clause.Values) == 0 || len(clause.Values) > 2 {
		return CaseRange{}, false
	}
	if len(clause.Values) == 1 {
		value, ok := flowir.EvalOperandConst(clause.Values[0], nil)
		return CaseRange{Min: value, Max: value}, ok
	}
	min, minOK := flowir.EvalOperandConst(clause.Values[0], nil)
	max, maxOK := flowir.EvalOperandConst(clause.Values[1], nil)
	return CaseRange{Min: min, Max: max}, minOK && maxOK
}

func caseIsStaticallyEmpty(clauses []flowir.CaseClauseIR) bool {
	ranges, ok := LiteralCaseRanges(clauses)
	if !ok || len(ranges) == 0 {
		return false
	}
	for _, r := range ranges {
		if r.Min <= r.Max {
			return false
		}
	}
	return true
}

func CaseClausesMatch(clauses []flowir.CaseClauseIR, selected int) (bool, bool) {
	if len(clauses) == 0 {
		return false, false
	}
	for _, clause := range clauses {
		if clause.Comparison {
			if len(clauses) != 1 || len(clause.Values) != 1 {
				return false, false
			}
			switch clause.Operator {
			case "=", "==", "!=", "<>", "<", "<=", ">", ">=":
			default:
				return false, false
			}
		} else if clause.Raw == "" || len(clause.Values) == 0 || len(clause.Values) > 2 {
			return false, false
		}
		for _, operand := range clause.Values {
			if _, ok := flowir.EvalOperandConst(operand, nil); !ok {
				return false, false
			}
		}
	}
	return execution.EvaluateCase(clauses, selected, true, nil, func(operand flowir.OperandIR) (int, bool) {
		return flowir.EvalOperandConst(operand, nil)
	}, nil)
}
