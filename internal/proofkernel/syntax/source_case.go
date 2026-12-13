package syntax

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func SourceCaseMatch(source string, selected int) (bool, bool) {
	clauses := SplitSourceTopLevel(source, ',')
	if len(clauses) == 0 {
		return false, false
	}
	for _, clause := range clauses {
		matched, ok := sourceCaseClause(strings.TrimSpace(clause), selected)
		if !ok {
			return false, false
		}
		if matched {
			return true, true
		}
	}
	return false, true
}

func sourceCaseClause(clause string, selected int) (bool, bool) {
	cursor := NewTokenCursor(clause, policy.DefaultSyntaxPolicy())
	first, firstOK := cursor.Pop()
	if firstOK && strings.EqualFold(first, "IS") {
		operator, ok := cursor.Pop()
		if !ok {
			return false, false
		}
		tail := strings.TrimSpace(clause[len(first):])
		if !strings.HasPrefix(tail, operator) {
			return false, false
		}
		operand, known := sourceConstantInteger(strings.TrimSpace(tail[len(operator):]))
		if !known {
			return false, false
		}
		if operator == "=" {
			operator = "=="
		}
		result, valid := value.IntBinary(operator, selected, operand)
		return result != 0, valid
	}
	left, right, ranged := SplitRange(clause)
	minimum, ok := sourceConstantInteger(left)
	if !ok {
		return false, false
	}
	maximum := minimum
	if ranged {
		maximum, ok = sourceConstantInteger(right)
	}
	return minimum <= selected && selected <= maximum, ok
}

func SourceCaseEmpty(source string) bool {
	clauses := SplitSourceTopLevel(source, ',')
	if len(clauses) == 0 {
		return false
	}
	for _, clause := range clauses {
		left, right, ranged := SplitRange(strings.TrimSpace(clause))
		if !ranged {
			return false
		}
		minimum, minOK := sourceConstantInteger(left)
		maximum, maxOK := sourceConstantInteger(right)
		if !minOK || !maxOK || minimum <= maximum {
			return false
		}
	}
	return true
}

func sourceConstantInteger(source string) (int, bool) {
	names := policy.DefaultNamePolicy()
	ref, ok := Parse(NewArena(), strings.TrimSpace(source), names, policy.DefaultSyntaxPolicy())
	if !ok {
		return 0, false
	}
	result, state := EvaluateConstant(ref, nil, names)
	return result.Min, state == ConstantKnown && result.Kind == value.IntegerValue && result.Constant()
}
