package proof

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"sort"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type returnGuardPredicate struct {
	op          string
	literal     pkvalue.Value
	offset      int
	offsets     []int
	constant    bool
	constantSet bool
	hasCall     bool
	left, right *returnGuardPredicate
}

func (g returnGuard) Matches(value flowvalue.Value) bool {
	if g.predicate == nil {
		return returnGuardMatches(value, g.operator, g.literal)
	}
	return g.predicate.Matches(value)
}

func (p *returnGuardPredicate) Matches(value flowvalue.Value) bool {
	if p.constantSet {
		return p.constant
	}
	switch p.op {
	case "!":
		return !p.left.Matches(value)
	case "&&":
		return p.left.Matches(value) && p.right.Matches(value)
	case "||":
		return p.left.Matches(value) || p.right.Matches(value)
	default:
		return returnGuardMatches(value, p.op, p.literal)
	}
}

func (p *returnGuardPredicate) MatchValues(lookup func(int) (flowvalue.Value, bool)) (bool, bool) {
	if p == nil {
		return false, false
	}
	if p.constantSet {
		return p.constant, true
	}
	switch p.op {
	case "!":
		value, ok := p.left.MatchValues(lookup)
		return !value, ok
	case "&&":
		left, lok := p.left.MatchValues(lookup)
		if lok && !left {
			return false, true
		}
		right, rok := p.right.MatchValues(lookup)
		if !lok || !rok {
			return false, false
		}
		return left && right, true
	case "||":
		left, lok := p.left.MatchValues(lookup)
		if lok && left {
			return true, true
		}
		right, rok := p.right.MatchValues(lookup)
		if !lok || !rok {
			return false, false
		}
		return left || right, true
	default:
		value, ok := lookup(p.offset)
		if !ok {
			return false, false
		}
		return returnGuardMatches(value, p.op, p.literal), true
	}
}

func (p *returnGuardPredicate) AffineOffsets() []int {
	if p == nil {
		return nil
	}
	return append([]int(nil), p.offsets...)
}

func mergeReturnGuardOffsets(left, right []int) []int {
	offsets := append(append([]int(nil), left...), right...)
	if len(offsets) < 2 {
		return offsets
	}
	sort.Ints(offsets)
	unique := offsets[:1]
	for _, offset := range offsets[1:] {
		if offset != unique[len(unique)-1] {
			unique = append(unique, offset)
		}
	}
	return unique
}

func parseReturnGuardPredicate(arena *flowir.Arena, id model.ExprID, counter string, policies ...pkpolicy.NamePolicy) (*returnGuardPredicate, string, bool) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	predicate, name, ok := parseReturnGuardPredicateNode(arena, id, counter, policy)
	if !ok || !predicate.hasCall {
		return nil, "", false
	}
	return predicate, name, true
}

func parseReturnGuardPredicateNode(arena *flowir.Arena, id model.ExprID, counter string, policy pkpolicy.NamePolicy) (*returnGuardPredicate, string, bool) {
	if arena == nil || !arena.Contains(id) {
		return nil, "", false
	}
	if value, ok := returnGuardConstID(arena, id); ok {
		return &returnGuardPredicate{constant: value != 0, constantSet: true}, "", true
	}
	n := arena.NodeAt(id)
	op := arena.SymbolValue(n.Symbol())
	if n.Kind == model.ExprUnary && op == "!" {
		child, name, ok := parseReturnGuardPredicateNode(arena, n.Left, counter, policy)
		if !ok {
			return nil, "", false
		}
		return &returnGuardPredicate{op: op, left: child, offset: child.offset, offsets: child.AffineOffsets(), hasCall: child.hasCall}, name, true
	}
	if n.Kind != model.ExprBinary {
		return nil, "", false
	}
	if op == "&&" || op == "||" {
		left, name, lok := parseReturnGuardPredicateNode(arena, n.Left, counter, policy)
		right, other, rok := parseReturnGuardPredicateNode(arena, n.Right, counter, policy)
		if !lok || !rok {
			return nil, "", false
		}
		if name != "" && other != "" && name != other {
			return nil, "", false
		}
		if name == "" {
			name = other
		}
		return &returnGuardPredicate{op: op, left: left, right: right, offset: left.offset, offsets: mergeReturnGuardOffsets(left.AffineOffsets(), right.AffineOffsets()), hasCall: left.hasCall || right.hasCall}, name, true
	}
	if op != "==" && op != "!=" && op != "<>" && op != "<" && op != "<=" && op != ">" && op != ">=" {
		return nil, "", false
	}
	call, literal := n.Left, n.Right
	if arena.NodeAt(literal).Kind == model.ExprCall {
		call, literal = literal, call
		op = invertReturnGuardRelation(op)
	}
	fn := arena.NodeAt(call)
	if fn.Kind != model.ExprCall || fn.Count != 1 {
		return nil, "", false
	}
	offset, ok := returnGuardAffineOffset(arena, arena.ArgumentAt(int(fn.Left)), counter, policy)
	if !ok {
		return nil, "", false
	}
	value, ok := returnGuardLiteral(arena, literal)
	if ok && op != "==" && op != "!=" && op != "<>" && value.Kind != pkvalue.IntegerValue {
		return nil, "", false
	}
	name, nameOK := policy.Normalize(pkpolicy.NameFunctions, arena.SymbolValue(fn.Symbol()))
	if !nameOK || name == "" {
		return nil, "", false
	}
	return &returnGuardPredicate{op: op, literal: value, offset: offset, offsets: []int{offset}, hasCall: true}, name, ok
}

func returnGuardAffineOffset(arena *flowir.Arena, id model.ExprID, counter string, policy pkpolicy.NamePolicy) (int, bool) {
	if arena == nil || !arena.Contains(id) {
		return 0, false
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprName {
		left, leftOK := policy.Normalize(pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()))
		right, rightOK := policy.Normalize(pkpolicy.NameVariables, counter)
		return 0, leftOK && rightOK && left == right
	}
	if node.Kind != model.ExprBinary || arena.SymbolValue(node.Symbol()) != "+" && arena.SymbolValue(node.Symbol()) != "-" {
		return 0, false
	}
	left := arena.NodeAt(node.Left)
	leftName, leftOK := policy.Normalize(pkpolicy.NameVariables, arena.SymbolValue(left.Symbol()))
	counterName, counterOK := policy.Normalize(pkpolicy.NameVariables, counter)
	if left.Kind == model.ExprName && leftOK && counterOK && leftName == counterName {
		value, ok := returnGuardConstID(arena, node.Right)
		if !ok || arena.SymbolValue(node.Symbol()) == "-" && value == flowir.IntMin() {
			return 0, false
		}
		if arena.SymbolValue(node.Symbol()) == "-" {
			value = -value
		}
		return value, true
	}
	if arena.SymbolValue(node.Symbol()) == "+" {
		right := arena.NodeAt(node.Right)
		rightName, rightOK := policy.Normalize(pkpolicy.NameVariables, arena.SymbolValue(right.Symbol()))
		if right.Kind == model.ExprName && rightOK && counterOK && rightName == counterName {
			value, ok := returnGuardConstID(arena, node.Left)
			return value, ok
		}
	}
	return 0, false
}

func returnGuardConstID(arena *flowir.Arena, id model.ExprID) (int, bool) {
	return evalReturnGuardConstID(arena, id)
}

func evalReturnGuardConstID(arena *flowir.Arena, id model.ExprID) (int, bool) {
	if arena == nil || !arena.Contains(id) {
		return 0, false
	}
	n := arena.NodeAt(id)
	op := arena.SymbolValue(n.Symbol())
	switch n.Kind {
	case model.ExprInteger:
		return n.Integer(), true
	case model.ExprUnary:
		value, ok := evalReturnGuardConstID(arena, n.Left)
		if !ok {
			return 0, false
		}
		switch op {
		case "+":
			return value, true
		case "-":
			return flowir.SubChecked(0, value)
		case "!":
			return flowir.BoolInt(value == 0), true
		case "~":
			return ^value, true
		}
	case model.ExprBinary:
		left, ok := evalReturnGuardConstID(arena, n.Left)
		if !ok {
			return 0, false
		}
		right, ok := evalReturnGuardConstID(arena, n.Right)
		if !ok {
			return 0, false
		}
		return flowir.EvalBinary(op, left, right)
	case model.ExprConditional:
		condition, ok := evalReturnGuardConstID(arena, n.Left)
		if !ok {
			return 0, false
		}
		left, leftOK := evalReturnGuardConstID(arena, n.Right)
		right, rightOK := evalReturnGuardConstID(arena, n.Third)
		if !leftOK || !rightOK {
			return 0, false
		}
		if condition != 0 {
			return left, true
		}
		return right, true
	}
	return 0, false
}

func invertReturnGuardRelation(op string) string {
	switch op {
	case "<":
		return ">"
	case "<=":
		return ">="
	case ">":
		return "<"
	case ">=":
		return "<="
	default:
		return op
	}
}
