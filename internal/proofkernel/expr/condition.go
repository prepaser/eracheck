package expr

import "strings"

type conditionConstraint struct {
	subject uint32
	min     int
	max     int
	exclude *int
}

type normalizedConditionTerm struct {
	id      uint32
	negated bool
}

type conditionHalfspace struct {
	bound int
	lower bool
	empty bool
	all   bool
}

func VerifyCondition(certificate ExprCertificate) (int, bool) {
	if value, ok := Verify(certificate); ok && value.Constant() {
		return value.Min, true
	}
	if ExpressionContainsStatefulCall(certificate, certificate.Root) {
		return 0, false
	}
	if value, ok := complementaryCondition(certificate, certificate.Root); ok {
		return value, true
	}
	if comparisonConditionGroup(certificate, certificate.Root, "&&", false) {
		return 0, true
	}
	if comparisonConditionGroup(certificate, certificate.Root, "||", true) {
		return 1, true
	}
	if value, ok := normalizedComparisonCondition(certificate, certificate.Root); ok {
		return value, true
	}
	return 0, false
}

func normalizedComparisonCondition(c ExprCertificate, root uint32) (int, bool) {
	if !normalizableCondition(c, root) {
		return 0, false
	}
	root, negated := stripConditionNegation(c, root, false)
	if root == 0 || int(root) >= len(c.Nodes) {
		return 0, false
	}
	node := c.Nodes[root]
	operator := node.Symbol
	if operator != "&&" && operator != "||" {
		return 0, false
	}
	if negated {
		operator = invertConditionLogicalOperator(operator)
	}
	var local [8]normalizedConditionTerm
	terms := flattenNormalizedCondition(c, root, negated, operator, local[:0])
	if operator == "&&" && impossibleNormalizedConditionConstraints(c, terms, false) {
		return 0, true
	}
	if operator == "||" && impossibleNormalizedConditionConstraints(c, terms, true) {
		return 1, true
	}
	return 0, false
}

func normalizableCondition(c ExprCertificate, id uint32) bool {
	if id == 0 || int(id) >= len(c.Nodes) {
		return false
	}
	node := c.Nodes[id]
	switch node.Kind {
	case ExprInteger, ExprString, ExprFact:
		return true
	case ExprUnary:
		return normalizableCondition(c, node.Left)
	case ExprBinary:
		return normalizableCondition(c, node.Left) && normalizableCondition(c, node.Right)
	case ExprConditional:
		return normalizableCondition(c, node.Left) && normalizableCondition(c, node.Right) &&
			normalizableCondition(c, node.Third)
	}
	return false
}

func stripConditionNegation(c ExprCertificate, id uint32, negated bool) (uint32, bool) {
	for id != 0 && int(id) < len(c.Nodes) {
		node := c.Nodes[id]
		if node.Kind != ExprUnary || node.Symbol != "!" {
			break
		}
		id, negated = node.Left, !negated
	}
	return id, negated
}

func invertConditionLogicalOperator(operator string) string {
	if operator == "&&" {
		return "||"
	}
	if operator == "||" {
		return "&&"
	}
	return ""
}

func flattenNormalizedCondition(
	c ExprCertificate,
	id uint32,
	negated bool,
	operator string,
	out []normalizedConditionTerm,
) []normalizedConditionTerm {
	id, negated = stripConditionNegation(c, id, negated)
	if id == 0 || int(id) >= len(c.Nodes) {
		return append(out, normalizedConditionTerm{id: id, negated: negated})
	}
	node := c.Nodes[id]
	current := node.Symbol
	if node.Kind == ExprBinary && (current == "&&" || current == "||") {
		if negated {
			current = invertConditionLogicalOperator(current)
		}
		if current == operator {
			out = flattenNormalizedCondition(c, node.Left, negated, operator, out)
			return flattenNormalizedCondition(c, node.Right, negated, operator, out)
		}
	}
	return append(out, normalizedConditionTerm{id: id, negated: negated})
}

func impossibleNormalizedConditionConstraints(
	c ExprCertificate,
	terms []normalizedConditionTerm,
	invert bool,
) bool {
	var local [8]conditionConstraint
	constraints := local[:0]
	for _, term := range terms {
		constraint, ok := exactConditionConstraint(c, term.id, term.negated != invert)
		if ok && stableConditionSubject(c, constraint.subject) {
			constraints = append(constraints, constraint)
		}
	}
	return impossibleConditionConstraints(c, constraints)
}

func comparisonConditionGroup(c ExprCertificate, root uint32, operator string, negated bool) bool {
	var terms []uint32
	terms = flattenCondition(c, root, operator, terms)
	constraints := make([]conditionConstraint, 0, len(terms))
	for _, term := range terms {
		constraint, ok := exactConditionConstraint(c, term, negated)
		if ok && stableConditionSubject(c, constraint.subject) {
			constraints = append(constraints, constraint)
		}
	}
	return impossibleConditionConstraints(c, constraints)
}

func flattenCondition(c ExprCertificate, id uint32, operator string, out []uint32) []uint32 {
	if int(id) >= len(c.Nodes) || c.Nodes[id].Kind != ExprBinary || c.Nodes[id].Symbol != operator {
		return append(out, id)
	}
	out = flattenCondition(c, c.Nodes[id].Left, operator, out)
	return flattenCondition(c, c.Nodes[id].Right, operator, out)
}

func exactConditionConstraint(c ExprCertificate, id uint32, negated bool) (conditionConstraint, bool) {
	if id == 0 || int(id) >= len(c.Nodes) || c.Nodes[id].Kind != ExprBinary {
		return conditionConstraint{}, false
	}
	node := c.Nodes[id]
	operator := node.Symbol
	if negated {
		operator = invertedComparison(operator)
	}
	switch operator {
	case "<", "<=", ">", ">=", "==", "!=", "<>":
	default:
		return conditionConstraint{}, false
	}
	subject := node.Left
	bound, known := verifiedConditionConstant(c, node.Right)
	if !known {
		bound, known = verifiedConditionConstant(c, node.Left)
		if !known {
			return conditionConstraint{}, false
		}
		subject = node.Right
		operator = reverseConditionComparison(operator)
	}
	constraint := conditionConstraint{subject: subject, min: minInt(), max: maxInt()}
	switch operator {
	case ">=":
		constraint.min = bound
	case ">":
		if bound == maxInt() {
			constraint.min, constraint.max = 1, 0
		} else {
			constraint.min = bound + 1
		}
	case "<=":
		constraint.max = bound
	case "<":
		if bound == minInt() {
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
	return constraint, true
}

func impossibleConditionConstraints(c ExprCertificate, constraints []conditionConstraint) bool {
	for i, first := range constraints {
		if impossibleConditionSubject(c, first, constraints[i+1:]) {
			return true
		}
	}
	return false
}

func impossibleConditionSubject(c ExprCertificate, first conditionConstraint, rest []conditionConstraint) bool {
	low, high := first.min, first.max
	if low > high {
		return true
	}
	excluded := excludedConditionValues(first)
	for _, next := range rest {
		if !sameCertificateExpression(c, first.subject, next.subject) {
			continue
		}
		low, high = max(low, next.min), min(high, next.max)
		addExcludedConditionValue(excluded, next)
		if low > high || excludedConditionDomain(low, high, excluded) {
			return true
		}
	}
	return false
}

func excludedConditionValues(constraint conditionConstraint) map[int]bool {
	values := map[int]bool{}
	addExcludedConditionValue(values, constraint)
	return values
}
func addExcludedConditionValue(values map[int]bool, constraint conditionConstraint) {
	if constraint.exclude != nil {
		values[*constraint.exclude] = true
	}
}

func excludedConditionDomain(low, high int, excluded map[int]bool) bool {
	if low > high {
		return true
	}
	if len(excluded) == 0 || uint(high)-uint(low) >= uint(len(excluded)) {
		return false
	}
	for value := low; value <= high; value++ {
		if !excluded[value] {
			return false
		}
		if value == maxInt() {
			break
		}
	}
	return true
}

func complementaryCondition(c ExprCertificate, id uint32) (int, bool) {
	node, left, right, ok := complementaryConditionHalves(c, id)
	if !ok {
		return 0, false
	}
	if node.Symbol == "||" {
		return complementaryOr(left, right)
	}
	return complementaryAnd(left, right)
}

func complementaryConditionHalves(c ExprCertificate, id uint32) (ExprNode, conditionHalfspace, conditionHalfspace, bool) {
	if id == 0 || int(id) >= len(c.Nodes) || c.Nodes[id].Kind != ExprBinary {
		return ExprNode{}, conditionHalfspace{}, conditionHalfspace{}, false
	}
	node := c.Nodes[id]
	if node.Symbol != "||" && node.Symbol != "&&" {
		return ExprNode{}, conditionHalfspace{}, conditionHalfspace{}, false
	}
	leftSubject, left, leftOK := conditionHalf(c, node.Left)
	rightSubject, right, rightOK := conditionHalf(c, node.Right)
	ok := leftOK && rightOK && sameCertificateExpression(c, leftSubject, rightSubject) && stableConditionSubject(c, leftSubject)
	return node, left, right, ok
}

func orderedConditionHalves(left, right conditionHalfspace) (conditionHalfspace, conditionHalfspace) {
	if !left.lower {
		return right, left
	}
	return left, right
}

func complementaryOr(left, right conditionHalfspace) (int, bool) {
	if left.all || right.all {
		return 1, true
	}
	if left.empty || right.empty || left.lower == right.lower {
		return 0, false
	}
	lower, upper := orderedConditionHalves(left, right)
	if lower.bound <= upper.bound || upper.bound != maxInt() && lower.bound == upper.bound+1 {
		return 1, true
	}
	return 0, false
}

func complementaryAnd(left, right conditionHalfspace) (int, bool) {
	if left.empty || right.empty {
		return 0, true
	}
	if left.all || right.all || left.lower == right.lower {
		return 0, false
	}
	lower, upper := orderedConditionHalves(left, right)
	return 0, lower.bound > upper.bound
}

func conditionHalf(c ExprCertificate, id uint32) (uint32, conditionHalfspace, bool) {
	node, ok := conditionHalfNode(c, id)
	if !ok {
		return 0, conditionHalfspace{}, false
	}
	subject, bound, operator, ok := conditionHalfOperand(c, node)
	if !ok {
		return 0, conditionHalfspace{}, false
	}
	return subject, newConditionHalf(operator, bound), true
}

func conditionHalfNode(c ExprCertificate, id uint32) (ExprNode, bool) {
	if id == 0 || int(id) >= len(c.Nodes) || c.Nodes[id].Kind != ExprBinary {
		return ExprNode{}, false
	}
	node := c.Nodes[id]
	return node, node.Symbol == "<" || node.Symbol == "<=" || node.Symbol == ">" || node.Symbol == ">="
}

func conditionHalfOperand(c ExprCertificate, node ExprNode) (uint32, int, string, bool) {
	if bound, ok := verifiedConditionConstant(c, node.Right); ok {
		return node.Left, bound, node.Symbol, true
	}
	bound, ok := verifiedConditionConstant(c, node.Left)
	return node.Right, bound, reverseConditionComparison(node.Symbol), ok
}

func newConditionHalf(operator string, bound int) conditionHalfspace {
	half := conditionHalfspace{}
	switch operator {
	case ">=":
		half.lower, half.bound = true, bound
	case ">":
		half.lower = true
		half.empty = bound == maxInt()
		if !half.empty {
			half.bound = bound + 1
		}
	case "<=":
		half.bound = bound
	case "<":
		half.empty = bound == minInt()
		if !half.empty {
			half.bound = bound - 1
		}
	}
	half.all = half.lower && half.bound == minInt() || !half.lower && half.bound == maxInt()
	return half
}

func verifiedConditionConstant(c ExprCertificate, id uint32) (int, bool) {
	copy := c
	copy.Root = id
	value, ok := Verify(copy)
	return value.Min, ok && value.Constant()
}

func stableConditionSubject(c ExprCertificate, id uint32) bool {
	if id == 0 || int(id) >= len(c.Nodes) {
		return false
	}
	node := c.Nodes[id]
	switch node.Kind {
	case ExprFact:
		return !node.Value.Constant()
	case ExprArray:
		name, known := c.NamePolicy.Normalize(NameVariables, node.Symbol)
		if !known && strings.EqualFold(node.Symbol, "RAND") || known && name == "RAND" {
			return false
		}
		children, ok := conditionNodeArgs(c, node)
		if !ok {
			return false
		}
		for _, child := range children {
			if _, ok := verifiedConditionConstant(c, child); !ok {
				return false
			}
		}
		return true
	case ExprUnary:
		return (node.Symbol == "+" || node.Symbol == "-" || node.Symbol == "!" || node.Symbol == "~") &&
			stableConditionSubject(c, node.Left)
	case ExprBinary:
		return stableConditionSubject(c, node.Left) && stableConditionSubject(c, node.Right)
	case ExprConditional:
		return stableConditionSubject(c, node.Left) && stableConditionSubject(c, node.Right) &&
			stableConditionSubject(c, node.Third)
	default:
		return false
	}
}

func sameCertificateExpression(c ExprCertificate, left, right uint32) bool {
	if left == right {
		return true
	}
	if left == 0 || right == 0 || int(left) >= len(c.Nodes) || int(right) >= len(c.Nodes) {
		return false
	}
	a, b := c.Nodes[left], c.Nodes[right]
	if a.Kind != b.Kind || !sameCertificateSymbol(c, a.Kind, a.Symbol, b.Symbol) || a.Value != b.Value || a.Count != b.Count {
		return false
	}
	return sameCertificateChildren(c, a, b)
}

func sameCertificateSymbol(c ExprCertificate, kind ExprNodeKind, left, right string) bool {
	switch kind {
	case ExprFact, ExprArray:
		return c.NamePolicy.Equal(NameVariables, left, right)
	case ExprCall:
		return c.NamePolicy.Equal(NameFunctions, left, right)
	default:
		return left == right
	}
}

func sameCertificateChildren(c ExprCertificate, a, b ExprNode) bool {
	switch a.Kind {
	case ExprUnary:
		return sameCertificateExpression(c, a.Left, b.Left)
	case ExprBinary:
		return sameCertificateExpression(c, a.Left, b.Left) && sameCertificateExpression(c, a.Right, b.Right)
	case ExprConditional:
		return sameCertificateExpression(c, a.Left, b.Left) && sameCertificateExpression(c, a.Right, b.Right) && sameCertificateExpression(c, a.Third, b.Third)
	case ExprCall, ExprArray:
		return sameCertificateArguments(c, a, b)
	}
	return true
}

func sameCertificateArguments(c ExprCertificate, a, b ExprNode) bool {
	left, leftOK := conditionNodeArgs(c, a)
	right, rightOK := conditionNodeArgs(c, b)
	if !leftOK || !rightOK || len(left) != len(right) {
		return false
	}
	for i := range left {
		if !sameCertificateExpression(c, left[i], right[i]) {
			return false
		}
	}
	return true
}

func invertedComparison(operator string) string {
	switch operator {
	case "<":
		return ">="
	case "<=":
		return ">"
	case ">":
		return "<="
	case ">=":
		return "<"
	case "==":
		return "!="
	case "!=", "<>":
		return "=="
	default:
		return ""
	}
}

func reverseConditionComparison(operator string) string {
	switch operator {
	case "<":
		return ">"
	case "<=":
		return ">="
	case ">":
		return "<"
	case ">=":
		return "<="
	default:
		return operator
	}
}

func conditionNodeArgs(c ExprCertificate, node ExprNode) ([]uint32, bool) {
	if uint64(node.First)+uint64(node.Count) > uint64(len(c.Args)) {
		return nil, false
	}
	return c.Args[node.First : node.First+node.Count], true
}
