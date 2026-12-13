package eval

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type compactConstraint struct {
	subject model.ExprID
	min     int
	max     int
	exclude *int
}

type normalizedConditionTerm struct {
	id      model.ExprID
	negated bool
}

func EvalConstConditionID(arena *flowir.Arena, id model.ExprID, consts map[string]int) (int, bool) {
	if expressionHasTripleSymbol(arena, id) {
		return 0, false
	}
	result := flowir.EvalConstantResultID(arena, id, consts)
	if result.State == flowir.ConstKnown {
		return result.Value, true
	}
	if result.State == flowir.ConstFault || result.Blocked {
		return 0, false
	}
	if value, ok := complementaryRangeConditionID(arena, id, consts); ok {
		return value, true
	}
	if comparisonGroupID(arena, id, consts, "&&", false) {
		return 0, true
	}
	if comparisonGroupID(arena, id, consts, "||", true) {
		return 1, true
	}
	if value, ok := normalizedComparisonConditionID(arena, id, consts); ok {
		return value, true
	}
	if !exactExprInputsID(arena, id, consts) {
		return 0, false
	}
	values := make(flowvalue.Env, len(consts))
	for name, value := range consts {
		values[name] = flowvalue.Constant(value)
	}
	value := EvalAbstractID(arena, id, values)
	if !value.IsConstant() || value.Kind == flowvalue.StringValue {
		return 0, false
	}
	return value.Min, true
}

func expressionHasTripleSymbol(arena *flowir.Arena, id model.ExprID) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprString && strings.ContainsAny(arena.SymbolValue(node.Symbol()), "*+=/$") {
		value := arena.SymbolValue(node.Symbol())
		return strings.Contains(value, "***") || strings.Contains(value, "+++") ||
			strings.Contains(value, "===") || strings.Contains(value, "///") || strings.Contains(value, "$$$")
	}
	if node.Kind == model.ExprCall && strings.EqualFold(arena.SymbolValue(node.Symbol()), "STRFORM") {
		for index := 0; index < int(node.Count); index++ {
			if expressionHasTripleSymbol(arena, arena.ArgumentAt(int(node.Left)+index)) {
				return true
			}
		}
	}
	switch node.Kind {
	case model.ExprUnary:
		return expressionHasTripleSymbol(arena, node.Left)
	case model.ExprBinary:
		return expressionHasTripleSymbol(arena, node.Left) || expressionHasTripleSymbol(arena, node.Right)
	case model.ExprConditional:
		return expressionHasTripleSymbol(arena, node.Left) || expressionHasTripleSymbol(arena, node.Right) || expressionHasTripleSymbol(arena, node.Third)
	case model.ExprArray:
		for index := 0; index < int(node.Count); index++ {
			if expressionHasTripleSymbol(arena, arena.ArgumentAt(int(node.Left)+index)) {
				return true
			}
		}
	}
	return false
}

func normalizedComparisonConditionID(
	arena *flowir.Arena,
	id model.ExprID,
	consts map[string]int,
) (int, bool) {
	if !normalizableConditionID(arena, id) {
		return 0, false
	}
	root, negated := stripConditionNegationID(arena, id, false)
	if arena == nil || !arena.Contains(root) {
		return 0, false
	}
	node := arena.NodeAt(root)
	operator := arena.SymbolValue(node.Symbol())
	if operator != "&&" && operator != "||" {
		return 0, false
	}
	if negated {
		operator = invertLogicalOperator(operator)
	}
	var local [8]normalizedConditionTerm
	terms := flattenNormalizedConditionID(arena, root, negated, operator, local[:0])
	if operator == "&&" && impossibleNormalizedConstraintsID(arena, terms, consts, false) {
		return 0, true
	}
	if operator == "||" && impossibleNormalizedConstraintsID(arena, terms, consts, true) {
		return 1, true
	}
	return 0, false
}

func normalizableConditionID(arena *flowir.Arena, id model.ExprID) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger, model.ExprString, model.ExprName:
		return true
	case model.ExprUnary:
		return normalizableConditionID(arena, node.Left)
	case model.ExprBinary:
		return normalizableConditionID(arena, node.Left) &&
			normalizableConditionID(arena, node.Right)
	case model.ExprConditional:
		return normalizableConditionID(arena, node.Left) &&
			normalizableConditionID(arena, node.Right) &&
			normalizableConditionID(arena, node.Third)
	}
	return false
}

func stripConditionNegationID(arena *flowir.Arena, id model.ExprID, negated bool) (model.ExprID, bool) {
	for arena != nil && arena.Contains(id) {
		node := arena.NodeAt(id)
		if node.Kind != model.ExprUnary || arena.SymbolValue(node.Symbol()) != "!" {
			break
		}
		id, negated = node.Left, !negated
	}
	return id, negated
}

func invertLogicalOperator(operator string) string {
	if operator == "&&" {
		return "||"
	}
	if operator == "||" {
		return "&&"
	}
	return ""
}

func flattenNormalizedConditionID(
	arena *flowir.Arena,
	id model.ExprID,
	negated bool,
	operator string,
	out []normalizedConditionTerm,
) []normalizedConditionTerm {
	id, negated = stripConditionNegationID(arena, id, negated)
	if arena == nil || !arena.Contains(id) {
		return append(out, normalizedConditionTerm{id: id, negated: negated})
	}
	node := arena.NodeAt(id)
	current := arena.SymbolValue(node.Symbol())
	if node.Kind == model.ExprBinary && (current == "&&" || current == "||") {
		if negated {
			current = invertLogicalOperator(current)
		}
		if current == operator {
			out = flattenNormalizedConditionID(arena, node.Left, negated, operator, out)
			return flattenNormalizedConditionID(arena, node.Right, negated, operator, out)
		}
	}
	return append(out, normalizedConditionTerm{id: id, negated: negated})
}

func impossibleNormalizedConstraintsID(
	arena *flowir.Arena,
	terms []normalizedConditionTerm,
	consts map[string]int,
	invert bool,
) bool {
	var local [8]compactConstraint
	constraints := local[:0]
	for _, term := range terms {
		constraint, ok := exactComparisonConstraintID(arena, term.id, consts, term.negated != invert)
		if ok && stableRangeSubjectID(arena, constraint.subject, consts) {
			constraints = append(constraints, constraint)
		}
	}
	return impossibleCompactConstraints(arena, constraints)
}

func exactExprInputsID(arena *flowir.Arena, id model.ExprID, consts map[string]int) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger, model.ExprString:
		return true
	case model.ExprName:
		_, ok := consts[flowir.Key(arena.SymbolValue(node.Symbol()))]
		return ok
	case model.ExprArray:
		return false
	case model.ExprUnary:
		return exactExprInputsID(arena, node.Left, consts)
	case model.ExprBinary:
		return exactExprInputsID(arena, node.Left, consts) &&
			exactExprInputsID(arena, node.Right, consts)
	case model.ExprConditional:
		return exactExprInputsID(arena, node.Left, consts) &&
			exactExprInputsID(arena, node.Right, consts) &&
			exactExprInputsID(arena, node.Third, consts)
	case model.ExprCall:
		for i := range int(node.Count) {
			if !exactExprInputsID(arena, arena.ArgumentAt(int(node.Left)+i), consts) {
				return false
			}
		}
		return true
	}
	return false
}

func comparisonGroupID(
	arena *flowir.Arena,
	id model.ExprID,
	consts map[string]int,
	op string,
	negated bool,
) bool {
	var localTerms [8]model.ExprID
	terms := flattenLogicalID(arena, id, op, localTerms[:0])
	var localConstraints [8]compactConstraint
	constraints := localConstraints[:0]
	for _, term := range terms {
		constraint, ok := exactComparisonConstraintID(arena, term, consts, negated)
		if ok && stableRangeSubjectID(arena, constraint.subject, consts) {
			constraints = append(constraints, constraint)
		}
	}
	return impossibleCompactConstraints(arena, constraints)
}

func flattenLogicalID(arena *flowir.Arena, id model.ExprID, op string, out []model.ExprID) []model.ExprID {
	if arena == nil || !arena.Contains(id) {
		return append(out, id)
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprBinary && arena.SymbolValue(node.Symbol()) == op {
		out = flattenLogicalID(arena, node.Left, op, out)
		return flattenLogicalID(arena, node.Right, op, out)
	}
	return append(out, id)
}

func exactComparisonConstraintID(
	arena *flowir.Arena,
	id model.ExprID,
	consts map[string]int,
	negated bool,
) (compactConstraint, bool) {
	if arena == nil || !arena.Contains(id) {
		return compactConstraint{}, false
	}
	node := arena.NodeAt(id)
	if node.Kind != model.ExprBinary {
		return compactConstraint{}, false
	}
	op, ok := normalizedComparisonOperator(arena.SymbolValue(node.Symbol()), negated)
	if !ok {
		return compactConstraint{}, false
	}
	subject := node.Left
	bound, known := flowir.EvalConstID(arena, node.Right, consts)
	if !known {
		bound, known = flowir.EvalConstID(arena, node.Left, consts)
		if !known {
			return compactConstraint{}, false
		}
		subject = node.Right
		op = ReverseComparison(op)
	}
	return compactComparisonConstraint(subject, op, bound), true
}

func normalizedComparisonOperator(op string, negated bool) (string, bool) {
	if !negated {
		switch op {
		case "<", "<=", ">", ">=", "==", "!=", "<>":
			return op, true
		}
		return "", false
	}
	switch op {
	case "<":
		return ">=", true
	case "<=":
		return ">", true
	case ">":
		return "<=", true
	case ">=":
		return "<", true
	case "==":
		return "!=", true
	case "!=", "<>":
		return "==", true
	}
	return "", false
}

func compactComparisonConstraint(subject model.ExprID, op string, bound int) compactConstraint {
	constraint := compactConstraint{subject: subject, min: flowir.IntMin(), max: flowir.IntMax()}
	switch op {
	case ">=":
		constraint.min = bound
	case ">":
		if bound == flowir.IntMax() {
			constraint.min, constraint.max = 1, 0
		} else {
			constraint.min = bound + 1
		}
	case "<=":
		constraint.max = bound
	case "<":
		if bound == flowir.IntMin() {
			constraint.min, constraint.max = 1, 0
		} else {
			constraint.max = bound - 1
		}
	case "==":
		constraint.min, constraint.max = bound, bound
	case "!=", "<>":
		excluded := bound
		constraint.exclude = &excluded
	}
	return constraint
}

func impossibleCompactConstraints(arena *flowir.Arena, constraints []compactConstraint) bool {
	for i, first := range constraints {
		if compactConstraintConflict(arena, first, constraints[i+1:]) {
			return true
		}
	}
	return false
}

func compactConstraintConflict(arena *flowir.Arena, first compactConstraint, rest []compactConstraint) bool {
	low, high := first.min, first.max
	if low > high {
		return true
	}
	excluded := map[int]bool{}
	if first.exclude != nil {
		excluded[*first.exclude] = true
	}
	for _, next := range rest {
		if !SameExprID(arena, first.subject, next.subject) {
			continue
		}
		low, high = max(low, next.min), min(high, next.max)
		if next.exclude != nil {
			excluded[*next.exclude] = true
		}
		if low > high || excludedDomain(low, high, excluded) {
			return true
		}
	}
	return false
}

func complementaryRangeConditionID(
	arena *flowir.Arena,
	id model.ExprID,
	consts map[string]int,
) (int, bool) {
	if arena == nil || !arena.Contains(id) {
		return 0, false
	}
	node := arena.NodeAt(id)
	if node.Kind != model.ExprBinary {
		return 0, false
	}
	op := arena.SymbolValue(node.Symbol())
	if op != "||" && op != "&&" {
		return 0, false
	}
	leftSubject, left, leftOK := comparisonHalfspaceID(arena, node.Left, consts)
	rightSubject, right, rightOK := comparisonHalfspaceID(arena, node.Right, consts)
	if !leftOK || !rightOK || !SameExprID(arena, leftSubject, rightSubject) ||
		!stableRangeSubjectID(arena, leftSubject, consts) {
		return 0, false
	}
	if op == "||" {
		return complementaryRangeOr(left, right)
	}
	return complementaryRangeAnd(left, right)
}

func comparisonHalfspaceID(
	arena *flowir.Arena,
	id model.ExprID,
	consts map[string]int,
) (model.ExprID, rangeHalfspace, bool) {
	if arena == nil || !arena.Contains(id) {
		return 0, rangeHalfspace{}, false
	}
	node := arena.NodeAt(id)
	if node.Kind != model.ExprBinary {
		return 0, rangeHalfspace{}, false
	}
	op := arena.SymbolValue(node.Symbol())
	switch op {
	case "<", "<=", ">", ">=":
	default:
		return 0, rangeHalfspace{}, false
	}
	subject := node.Left
	bound, known := flowir.EvalConstID(arena, node.Right, consts)
	if !known {
		bound, known = flowir.EvalConstID(arena, node.Left, consts)
		if !known {
			return 0, rangeHalfspace{}, false
		}
		subject = node.Right
		op = ReverseComparison(op)
	}
	return subject, newRangeHalfspace(op, bound), true
}

func stableRangeSubjectID(arena *flowir.Arena, id model.ExprID, consts map[string]int) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprName:
		_, constant := consts[flowir.Key(arena.SymbolValue(node.Symbol()))]
		return !constant
	case model.ExprArray:
		if flowir.Key(arena.SymbolValue(node.Symbol())) == "RAND" {
			return false
		}
		for i := range int(node.Count) {
			if _, ok := flowir.EvalConstID(arena, arena.ArgumentAt(int(node.Left)+i), consts); !ok {
				return false
			}
		}
		return true
	case model.ExprUnary:
		op := arena.SymbolValue(node.Symbol())
		return (op == "+" || op == "-" || op == "!" || op == "~") &&
			stableRangeSubjectID(arena, node.Left, consts)
	case model.ExprBinary:
		return stableRangeSubjectID(arena, node.Left, consts) &&
			stableRangeSubjectID(arena, node.Right, consts)
	case model.ExprConditional:
		return stableRangeSubjectID(arena, node.Left, consts) &&
			stableRangeSubjectID(arena, node.Right, consts) &&
			stableRangeSubjectID(arena, node.Third, consts)
	}
	return false
}

func SameExprID(arena *flowir.Arena, left, right model.ExprID) bool {
	if left == right {
		return true
	}
	if arena == nil || left == 0 || right == 0 ||
		!arena.Contains(left) || !arena.Contains(right) {
		return false
	}
	a, b := arena.NodeAt(left), arena.NodeAt(right)
	if a.Kind != b.Kind || a.Count != b.Count || !sameExprData(arena, a, b) {
		return false
	}
	switch a.Kind {
	case model.ExprUnary:
		return SameExprID(arena, a.Left, b.Left)
	case model.ExprBinary:
		return SameExprID(arena, a.Left, b.Left) && SameExprID(arena, a.Right, b.Right)
	case model.ExprConditional:
		return SameExprID(arena, a.Left, b.Left) &&
			SameExprID(arena, a.Right, b.Right) &&
			SameExprID(arena, a.Third, b.Third)
	case model.ExprCall, model.ExprArray:
		for i := range int(a.Count) {
			if !SameExprID(arena, arena.ArgumentAt(int(a.Left)+i), arena.ArgumentAt(int(b.Left)+i)) {
				return false
			}
		}
	}
	return true
}

func sameExprData(arena *flowir.Arena, left, right model.ExprNode) bool {
	switch left.Kind {
	case model.ExprInteger:
		return left.Integer() == right.Integer()
	case model.ExprName:
		return arena.ArenaPolicy().Equal(pkpolicy.NameVariables, arena.SymbolValue(left.Symbol()), arena.SymbolValue(right.Symbol()))
	case model.ExprCall:
		return arena.ArenaPolicy().Equal(pkpolicy.NameFunctions, arena.SymbolValue(left.Symbol()), arena.SymbolValue(right.Symbol()))
	case model.ExprArray:
		return arena.ArenaPolicy().Equal(pkpolicy.NameVariables, arena.SymbolValue(left.Symbol()), arena.SymbolValue(right.Symbol()))
	case model.ExprString, model.ExprUnary, model.ExprBinary:
		return arena.SymbolValue(left.Symbol()) == arena.SymbolValue(right.Symbol())
	default:
		return true
	}
}
