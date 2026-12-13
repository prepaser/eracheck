package eval

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func evalConstCondition(source string, consts map[string]int) (int, bool) {
	arena, id, ok := flowir.ParseScratchExpr(source)
	if !ok {
		return 0, false
	}
	return EvalConstConditionID(&arena, id, consts)
}

type exactComparisonConstraint struct {
	subject flowir.Expr
	min     int
	max     int
	exclude *int
}

func contradictoryComparisonGroup(x flowir.Expr, consts map[string]int) bool {
	var terms []flowir.Expr
	flattenLogical(x, "&&", &terms)
	constraints := make([]exactComparisonConstraint, 0, len(terms))
	for _, term := range terms {
		constraint, ok := comparisonConstraintFor(term, consts)
		if ok && stableRangeSubject(constraint.subject, consts) {
			constraints = append(constraints, constraint)
		}
	}
	return impossibleComparisonConstraints(constraints)
}

func tautologicalComparisonGroup(x flowir.Expr, consts map[string]int) bool {
	var terms []flowir.Expr
	flattenLogical(x, "||", &terms)
	constraints := make([]exactComparisonConstraint, 0, len(terms))
	for _, term := range terms {
		constraint, ok := negatedComparisonConstraintFor(term, consts)
		if ok && stableRangeSubject(constraint.subject, consts) {
			constraints = append(constraints, constraint)
		}
	}
	return impossibleComparisonConstraints(constraints)
}

func impossibleComparisonConstraints(constraints []exactComparisonConstraint) bool {
	for i, first := range constraints {
		if comparisonConstraintConflict(first, constraints[i+1:]) {
			return true
		}
	}
	return false
}

func comparisonConstraintConflict(first exactComparisonConstraint, rest []exactComparisonConstraint) bool {
	low, high := first.min, first.max
	if low > high {
		return true
	}
	excluded := map[int]bool{}
	if first.exclude != nil {
		excluded[*first.exclude] = true
	}
	for _, next := range rest {
		if !sameExpr(first.subject, next.subject) {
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

func excludedDomain(low, high int, excluded map[int]bool) bool {
	if low > high {
		return true
	}
	count := 0
	for value := range excluded {
		if value >= low && value <= high {
			count++
		}
	}
	return uint64(high)-uint64(low) < uint64(count)
}

func flattenLogical(x flowir.Expr, op string, out *[]flowir.Expr) {
	x = flowir.ExpandExpr(x)
	if binary, ok := x.(flowir.BinaryExpr); ok && binary.Op == op {
		flattenLogical(binary.Left, op, out)
		flattenLogical(binary.Right, op, out)
		return
	}
	*out = append(*out, x)
}

func comparisonConstraintFor(x flowir.Expr, consts map[string]int) (exactComparisonConstraint, bool) {
	x = flowir.ExpandExpr(x)
	comparison, ok := x.(flowir.BinaryExpr)
	if !ok {
		return exactComparisonConstraint{}, false
	}
	switch comparison.Op {
	case "<", "<=", ">", ">=", "==", "!=", "<>":
	default:
		return exactComparisonConstraint{}, false
	}
	subject, bound, known := comparison.Left, 0, false
	if bound, known = comparison.Right.Eval(consts); !known {
		if bound, known = comparison.Left.Eval(consts); !known {
			return exactComparisonConstraint{}, false
		}
		subject = comparison.Right
		comparison.Op = ReverseComparison(comparison.Op)
	}
	constraint := exactComparisonConstraint{subject: subject, min: flowir.IntMin(), max: flowir.IntMax()}
	switch comparison.Op {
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
		constraint.exclude = &bound
	}
	return constraint, true
}

func negatedComparisonConstraintFor(x flowir.Expr, consts map[string]int) (exactComparisonConstraint, bool) {
	x = flowir.ExpandExpr(x)
	comparison, ok := x.(flowir.BinaryExpr)
	if !ok {
		return exactComparisonConstraint{}, false
	}
	switch comparison.Op {
	case "<":
		comparison.Op = ">="
	case "<=":
		comparison.Op = ">"
	case ">":
		comparison.Op = "<="
	case ">=":
		comparison.Op = "<"
	case "==":
		comparison.Op = "!="
	case "!=", "<>":
		comparison.Op = "=="
	default:
		return exactComparisonConstraint{}, false
	}
	return comparisonConstraintFor(comparison, consts)
}

type rangeHalfspace struct {
	lower bool
	bound int
	empty bool
	all   bool
}

func complementaryRangeCondition(x flowir.Expr, consts map[string]int) (int, bool) {
	x = flowir.ExpandExpr(x)
	logical, ok := x.(flowir.BinaryExpr)
	if !ok || logical.Op != "||" && logical.Op != "&&" {
		return 0, false
	}
	leftSubject, left, leftOK := comparisonHalfspace(logical.Left, consts)
	rightSubject, right, rightOK := comparisonHalfspace(logical.Right, consts)
	if !leftOK || !rightOK || !sameExpr(leftSubject, rightSubject) || !stableRangeSubject(leftSubject, consts) {
		return 0, false
	}
	if logical.Op == "||" {
		return complementaryRangeOr(left, right)
	}
	return complementaryRangeAnd(left, right)
}

func complementaryRangeOr(left, right rangeHalfspace) (int, bool) {
	if left.all || right.all {
		return 1, true
	}
	if left.empty || right.empty || left.lower == right.lower {
		return 0, false
	}
	lower, upper := orderedHalfspaces(left, right)
	if lower.bound <= upper.bound || upper.bound != flowir.IntMax() && lower.bound == upper.bound+1 {
		return 1, true
	}
	return 0, false
}

func complementaryRangeAnd(left, right rangeHalfspace) (int, bool) {
	if left.empty || right.empty {
		return 0, true
	}
	if left.all || right.all || left.lower == right.lower {
		return 0, false
	}
	lower, upper := orderedHalfspaces(left, right)
	if lower.bound > upper.bound {
		return 0, true
	}
	return 0, false
}

func orderedHalfspaces(left, right rangeHalfspace) (rangeHalfspace, rangeHalfspace) {
	if left.lower {
		return left, right
	}
	return right, left
}

func comparisonHalfspace(x flowir.Expr, consts map[string]int) (flowir.Expr, rangeHalfspace, bool) {
	x = flowir.ExpandExpr(x)
	comparison, ok := x.(flowir.BinaryExpr)
	if !ok {
		return nil, rangeHalfspace{}, false
	}
	switch comparison.Op {
	case "<", "<=", ">", ">=":
	default:
		return nil, rangeHalfspace{}, false
	}
	subject, bound, known := comparison.Left, 0, false
	if bound, known = comparison.Right.Eval(consts); !known {
		if bound, known = comparison.Left.Eval(consts); !known {
			return nil, rangeHalfspace{}, false
		}
		subject = comparison.Right
		comparison.Op = ReverseComparison(comparison.Op)
	}
	return subject, newRangeHalfspace(comparison.Op, bound), true
}

func newRangeHalfspace(op string, bound int) rangeHalfspace {
	halfspace := rangeHalfspace{}
	switch op {
	case ">=":
		halfspace.lower, halfspace.bound = true, bound
	case ">":
		halfspace.lower = true
		if bound == flowir.IntMax() {
			halfspace.empty = true
		} else {
			halfspace.bound = bound + 1
		}
	case "<=":
		halfspace.bound = bound
	case "<":
		if bound == flowir.IntMin() {
			halfspace.empty = true
		} else {
			halfspace.bound = bound - 1
		}
	}
	if halfspace.lower && halfspace.bound == flowir.IntMin() || !halfspace.lower && halfspace.bound == flowir.IntMax() {
		halfspace.all = true
	}
	return halfspace
}

func stableRangeSubject(x flowir.Expr, consts map[string]int) bool {
	x = flowir.ExpandExpr(x)
	switch x := x.(type) {
	case flowir.NameExpr:
		_, constant := consts[flowir.Key(string(x))]
		return !constant
	case flowir.ArrayExpr:
		if flowir.Key(x.Name) == "RAND" {
			return false
		}
		for _, index := range x.Indices {
			if _, ok := index.Eval(consts); !ok {
				return false
			}
		}
		return true
	case flowir.UnaryExpr:
		return stableRangeSubject(x.X, consts)
	case flowir.BinaryExpr:
		return stableRangeSubject(x.Left, consts) && stableRangeSubject(x.Right, consts)
	case flowir.ConditionalExpr:
		return stableRangeSubject(x.Condition, consts) &&
			stableRangeSubject(x.WhenTrue, consts) &&
			stableRangeSubject(x.WhenFalse, consts)
	}
	return false
}

func sameExpr(left, right flowir.Expr) bool {
	left, right = flowir.ExpandExpr(left), flowir.ExpandExpr(right)
	switch left := left.(type) {
	case flowir.IntExpr:
		right, ok := right.(flowir.IntExpr)
		return ok && left == right
	case flowir.StringExpr:
		right, ok := right.(flowir.StringExpr)
		return ok && left == right
	case flowir.NameExpr:
		right, ok := right.(flowir.NameExpr)
		return ok && flowir.Key(string(left)) == flowir.Key(string(right))
	case flowir.ArrayExpr:
		right, ok := right.(flowir.ArrayExpr)
		if !ok || flowir.Key(left.Name) != flowir.Key(right.Name) || len(left.Indices) != len(right.Indices) {
			return false
		}
		for i := range left.Indices {
			if !sameExpr(left.Indices[i], right.Indices[i]) {
				return false
			}
		}
		return true
	case flowir.UnaryExpr:
		right, ok := right.(flowir.UnaryExpr)
		return ok && left.Op == right.Op && sameExpr(left.X, right.X)
	case flowir.BinaryExpr:
		right, ok := right.(flowir.BinaryExpr)
		return ok && left.Op == right.Op && sameExpr(left.Left, right.Left) && sameExpr(left.Right, right.Right)
	case flowir.ConditionalExpr:
		right, ok := right.(flowir.ConditionalExpr)
		return ok && sameExpr(left.Condition, right.Condition) &&
			sameExpr(left.WhenTrue, right.WhenTrue) &&
			sameExpr(left.WhenFalse, right.WhenFalse)
	}
	return false
}
