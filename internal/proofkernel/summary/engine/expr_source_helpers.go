package engine

import (
	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"crypto/sha256"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	encodingbinary "encoding/binary"

	"math"
	"strings"

	pkcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"

	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func formCFGIdentity(cfg graph.CFGCertificate) [sha256.Size]byte {
	for _, node := range cfg.Nodes {
		if node.FormTarget != nil && node.FormTarget.HasFacts() {
			return FormSourceHash(cfg)
		}
	}
	return [sha256.Size]byte{}
}

// FormSourceHash excludes synthetic exit nodes from the source identity.
func FormSourceHash(cfg graph.CFGCertificate) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte(cfg.NamePolicy.Revision()))
	h.Write([]byte(cfg.FunctionIdentity))
	var size [8]byte
	nodes := cfg.Nodes
	for len(nodes) > 0 && nodes[len(nodes)-1].Source == "" {
		nodes = nodes[:len(nodes)-1]
	}
	for _, node := range nodes {
		encodingbinary.LittleEndian.PutUint64(size[:], uint64(len(node.Source)))
		h.Write(size[:])
		h.Write([]byte(node.Source))
	}
	var digest [sha256.Size]byte
	copy(digest[:], h.Sum(nil))
	return digest
}
func formTargetMatchesNode(proof *evidence.FormTargetBinding, identity [sha256.Size]byte, source string, at int) bool {
	return proof != nil && proof.MatchesNode(identity, source, at)
}

func key(source string) string { return strings.ToUpper(strings.TrimSpace(source)) }
func withSourceExpression(source string, use func(summaryExprRef) bool) bool {
	return withSourceExpressionNamePolicy(source, defaultNamePolicy(), defaultSyntaxPolicy(), use)
}
func withSourceExpressionNamePolicy(source string, names policy2.NamePolicy, syntaxPolicy policy2.SyntaxPolicy, use func(summaryExprRef) bool) bool {
	arena := &summaryExprArena{policy: names}
	expression, ok := parseSummaryExpressionWithPolicies(arena, source, names, syntaxPolicy)
	return ok && use(expression)
}
func evalCompactSourceConstant(expression summaryExprRef) (value2.Value, bool) {
	if !expression.valid() {
		return Unknown(), false
	}
	value, state := pksyntax.EvaluateConstant(expression.syntaxRef(), nil, expression.arena.policy)
	return value, state == pksyntax.ConstantKnown
}
func VerifySourceExpressionWithPolicy(source string, certificate expr.ExprCertificate, policy policy2.SyntaxPolicy) bool {
	copy := certificate
	copy.SyntaxPolicy = policy
	return VerifySourceExpression(source, copy)
}
func sourceForHeader(source string) ([4]string, bool) {
	return pksyntax.ForHeader(source, defaultSyntaxPolicy())
}
func sourceSplitTopLevel(source string) ([]string, bool) { return pksyntax.SplitTopLevel(source) }
func sourceFormName(source string) string                { return pksyntax.FormName(source, defaultSyntaxPolicy()) }
func trimSyntaxSpace(source string, syntax policy2.SyntaxPolicy) string {
	return pksyntax.TrimSpace(source, syntax)
}

func sourceCaseMatch(source string, selected int) (bool, bool) {
	clauses := pksyntax.SplitSourceTopLevel(source, ',')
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
	if strings.HasPrefix(strings.ToUpper(clause), "IS ") {
		operator, operand := sourceComparison(strings.TrimSpace(clause[3:]))
		value, ok := evalSourceConstantText(operand)
		return ok && operator != "" && compareSourceCase(selected, value, operator), ok && operator != ""
	}
	left, right, ranged := pksyntax.SplitRange(clause)
	minimum, ok := evalSourceConstantText(left)
	if !ok {
		return false, false
	}
	maximum, ok := sourceCaseMaximum(right, minimum, ranged)
	return minimum <= selected && selected <= maximum, ok
}
func sourceCaseMaximum(source string, fallback int, ranged bool) (int, bool) {
	if !ranged {
		return fallback, true
	}
	return evalSourceConstantText(source)
}
func sourceCaseEmpty(source string) bool {
	clauses := pksyntax.SplitSourceTopLevel(source, ',')
	if len(clauses) == 0 {
		return false
	}
	for _, clause := range clauses {
		left, right, ranged := pksyntax.SplitRange(strings.TrimSpace(clause))
		if !ranged {
			return false
		}
		minimum, minOK := evalSourceConstantText(left)
		maximum, maxOK := evalSourceConstantText(right)
		if !minOK || !maxOK || minimum <= maximum {
			return false
		}
	}
	return true
}
func compareSourceCase(left, right int, operator string) bool {
	switch operator {
	case "=", "==":
		return left == right
	case "!=", "<>":
		return left != right
	case "<":
		return left < right
	case "<=":
		return left <= right
	case ">":
		return left > right
	case ">=":
		return left >= right
	}
	return false
}
func evalSourceConstantText(source string) (int, bool) { return evalSourceInteger(source) }
func evalSourceInteger(source string) (int, bool) {
	arena := &summaryExprArena{}
	expression, ok := parseSummaryExpressionIn(arena, strings.TrimSpace(source))
	if !ok {
		return 0, false
	}
	value, known := evalCompactSourceConstant(expression)
	return value.Min, known && value.Kind == value2.IntegerValue && value.Constant()
}
func verifierCommandContract(name string, profile value2.EngineProfile, arity int) (pkcontracts.Contract, bool) {
	return pkcontracts.VerifierCommandContract(name, profile, arity)
}

func sourceForBounds(start, end, step int) (int, int, bool) {
	if step == 0 || step > 0 && start >= end || step < 0 && start <= end {
		return 0, 0, false
	}
	if step > 0 {
		last, ok := sourceCheckedForLast(start, end, step)
		return start, last, ok
	}
	last, ok := sourceCheckedForLast(start, end, step)
	return last, start, ok
}
func sourceCheckedForLast(start, end, step int) (int, bool) {
	if step > 0 {
		endMinusOne, ok := sourceCheckedSub(end, 1)
		if !ok {
			return 0, false
		}
		delta, ok := sourceCheckedSub(endMinusOne, start)
		if !ok || delta < 0 {
			return 0, false
		}
		distance, ok := sourceCheckedMul(delta/step, step)
		if !ok {
			return 0, false
		}
		return sourceCheckedAdd(start, distance)
	}
	if step == math.MinInt {
		return 0, false
	}
	startMinusOne, ok := sourceCheckedSub(start, 1)
	if !ok {
		return 0, false
	}
	delta, ok := sourceCheckedSub(startMinusOne, end)
	if !ok || delta < 0 {
		return 0, false
	}
	distance, ok := sourceCheckedMul(delta/(-step), step)
	if !ok {
		return 0, false
	}
	return sourceCheckedAdd(start, distance)
}
func sourceCheckedAdd(left, right int) (int, bool) {
	if right > 0 && left > math.MaxInt-right || right < 0 && left < math.MinInt-right {
		return 0, false
	}
	return left + right, true
}
func certificateNode(c expr.ExprCertificate, id uint32) (expr.ExprNode, bool) {
	if id == 0 || int(id) >= len(c.Nodes) {
		return expr.ExprNode{}, false
	}
	return c.Nodes[id], true
}
func certificateExactInteger(c expr.ExprCertificate, id uint32) (int, bool) {
	copy := c
	copy.Root = id
	copy.Source = ""
	value, ok := Verify(copy)
	return value.Min, ok && value.Constant()
}
func certificateAffineCounterOffset(c expr.ExprCertificate, counter string) (int, bool) {
	node, ok := certificateNode(c, c.Root)
	if !ok {
		return 0, false
	}
	if node.Kind == expr.ExprFact && c.NamePolicy.Equal(policy2.NameVariables, node.Symbol, counter) {
		return 0, true
	}
	if node.Kind != expr.ExprBinary || node.Symbol != "+" && node.Symbol != "-" {
		return 0, false
	}
	left, lok := certificateNode(c, node.Left)
	right, rok := certificateNode(c, node.Right)
	if !lok || !rok {
		return 0, false
	}
	if left.Kind == expr.ExprFact && c.NamePolicy.Equal(policy2.NameVariables, left.Symbol, counter) {
		value, ok := certificateExactInteger(c, node.Right)
		if !ok || node.Symbol == "-" && value == math.MinInt {
			return 0, false
		}
		if node.Symbol == "-" {
			value = -value
		}
		return value, true
	}
	if node.Symbol == "+" && right.Kind == expr.ExprFact && c.NamePolicy.Equal(policy2.NameVariables, right.Symbol, counter) {
		return certificateExactInteger(c, node.Left)
	}
	return 0, false
}
func sourceIsAssignment(source string) bool {
	_, _, _, ok := pksyntax.AssignmentParts(source, defaultSyntaxPolicy())
	return ok
}

func nodeArgs(c expr.ExprCertificate, node expr.ExprNode) ([]uint32, bool) {
	if uint64(node.First)+uint64(node.Count) > uint64(len(c.Args)) {
		return nil, false
	}
	return c.Args[node.First : node.First+node.Count], true
}

func sourceCheckedSub(left, right int) (int, bool) {
	if right > 0 && left < math.MinInt+right || right < 0 && left > math.MaxInt+right {
		return 0, false
	}
	return left - right, true
}

func sourceCheckedMul(left, right int) (int, bool) {
	if left == 0 || right == 0 {
		return 0, true
	}
	if left == -1 && right == math.MinInt || right == -1 && left == math.MinInt {
		return 0, false
	}
	value := left * right
	return value, value/right == left
}

func sourceComparison(source string) (string, string) {
	for _, operator := range []string{"==", "!=", "<>", "<=", ">=", "<", ">", "="} {
		if strings.HasPrefix(source, operator) {
			return operator, strings.TrimSpace(source[len(operator):])
		}
	}
	return "", ""
}
