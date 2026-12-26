package loop

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func forSelectionCondition(selector, operand string) (string, bool) {
	clauses, ok := syntax.SplitTopLevel(operand)
	if !ok || len(clauses) == 0 {
		return "", false
	}
	var conditions []string
	for _, raw := range clauses {
		clause := strings.TrimSpace(raw)
		var condition string
		if len(clause) >= 3 && strings.EqualFold(clause[:2], "IS") {
			operator, rest := syntax.Comparison(strings.TrimSpace(clause[2:]))
			if _, err := strconv.Atoi(rest); err != nil || operator == "" {
				return "", false
			}
			if operator == "=" {
				operator = "=="
			}
			condition = selector + " " + operator + " " + rest
		} else {
			left, right, ranged := syntax.SplitRange(clause)
			left = strings.TrimSpace(left)
			if _, err := strconv.Atoi(left); err != nil {
				return "", false
			}
			if ranged {
				right = strings.TrimSpace(right)
				if _, err := strconv.Atoi(right); err != nil {
					return "", false
				}
				condition = selector + " >= " + left + " && " + selector + " <= " + right
			} else {
				condition = selector + " == " + left
			}
		}
		conditions = append(conditions, "("+condition+")")
	}
	return strings.Join(conditions, " || "), true
}
