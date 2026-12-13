package proof

import (
	model "github.com/prepaser/eracheck/internal/model"
	proofloop "github.com/prepaser/eracheck/internal/proofkernel/loop"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"sort"
	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

// returnRegionPlan is the analyzer-side, model-native counterpart of the
// proofkernel ReturnRegionsGate. It is intentionally narrow: a single numeric
// by-value formal and literal returns only.
type ReturnRegionPlan struct {
	Formal   string                         `json:"-"`
	Regions  []ReturnRegion                 `json:"-"`
	Identity proofloop.ReturnRegionIdentity `json:"-"`
}

type ReturnRegion struct {
	min, max int
	value    flowvalue.Value
}

type ReturnRegionFlowLine struct {
	Ir      flowir.Statement `json:"-"`
	Command string           `json:"-"`
}

func flowFormalOperand(operand flowir.OperandIR, formal string) bool {
	if !operand.Parsed || operand.Arena == nil || !operand.Arena.Contains(operand.Expression) {
		return false
	}
	node := operand.Arena.NodeAt(operand.Expression)
	return node.Kind == model.ExprName && flowFormalName(operand.Arena.SymbolValue(node.Symbol()), formal, operand.Arena.ArenaPolicy())
}

func flowFormalName(name, formal string, policies ...pkpolicy.NamePolicy) bool {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	name = flowir.StateName(policy, pkpolicy.NameVariables, name)
	formal = flowir.StateName(policy, pkpolicy.NameVariables, formal)
	return name == formal || strings.HasSuffix(formal, ":0") && name == strings.TrimSuffix(formal, ":0")
}

func CompileFlowIfRegions(lines []ReturnRegionFlowLine, formal string) ([]ReturnRegion, bool) {
	if len(lines) < 5 || lines[0].Command != "IF" {
		return nil, false
	}
	at := 1
	remaining := []flowRegionInterval{{flowRegionMinInt(), flowRegionMaxInt()}}
	var regions []ReturnRegion
	for {
		condition := lines[at-1].Ir.CachedExpression()
		trueIntervals, valid := flowReturnCondition(condition, formal)
		if !valid {
			return nil, false
		}
		value, next, stop, valid := flowLiteralReturnBranch(lines, at)
		if !valid {
			return nil, false
		}
		for _, interval := range flowIntersectIntervals(remaining, trueIntervals) {
			regions = append(regions, ReturnRegion{interval.min, interval.max, value})
		}
		remaining = flowSubtractIntervals(remaining, trueIntervals)
		if stop == "ELSEIF" {
			if next >= len(lines) || lines[next].Command != "ELSEIF" {
				return nil, false
			}
			at = next + 1
			continue
		}
		if stop != "ELSE" || next >= len(lines) || lines[next].Command != "ELSE" {
			return nil, false
		}
		value, end, _, valid := flowLiteralReturnBranch(lines, next+1)
		if !valid || end >= len(lines) || lines[end].Command != "ENDIF" || end != len(lines)-1 {
			return nil, false
		}
		for _, interval := range remaining {
			regions = append(regions, ReturnRegion{interval.min, interval.max, value})
		}
		return regions, true
	}
}

func flowLiteralReturnBranch(lines []ReturnRegionFlowLine, at int) (value flowvalue.Value, next int, stop string, ok bool) {
	if at < 0 || at >= len(lines) || lines[at].Command != "RETURNF" {
		return flowvalue.Unknown(), 0, "", false
	}
	operand := lines[at].Ir.CachedExpression()
	if !operand.Parsed || operand.Arena == nil || !operand.Arena.Contains(operand.Expression) {
		return flowvalue.Unknown(), 0, "", false
	}
	value, valid := flowLiteralValue(operand.Arena, operand.Expression)
	if !valid {
		return flowvalue.Unknown(), 0, "", false
	}
	if at+1 >= len(lines) {
		return flowvalue.Unknown(), 0, "", false
	}
	stop = lines[at+1].Command
	return value, at + 1, stop, true
}

func CompileFlowSelectRegions(lines []ReturnRegionFlowLine, formal string) ([]ReturnRegion, bool) {
	if len(lines) < 5 || lines[0].Command != "SELECTCASE" || !flowFormalOperand(lines[0].Ir.CachedExpression(), formal) {
		return nil, false
	}
	at := 1
	var regions []ReturnRegion
	var explicit []flowRegionInterval
	hasElse := false
	for at < len(lines) {
		switch lines[at].Command {
		case "CASE":
			if hasElse {
				return nil, false
			}
			ranges, ok := flowCaseRanges(lines[at].Ir.CachedCaseClauses())
			if !ok {
				return nil, false
			}
			for _, candidate := range ranges {
				for _, prior := range explicit {
					if flowIntervalsOverlap(candidate, prior) {
						return nil, false
					}
				}
				explicit = append(explicit, candidate)
			}
			value, next, stop, ok := flowLiteralReturnBranch(lines, at+1)
			if !ok || stop != "CASE" && stop != "CASEELSE" && stop != "ENDSELECT" {
				return nil, false
			}
			for _, candidate := range ranges {
				regions = append(regions, ReturnRegion{candidate.min, candidate.max, value})
			}
			at = next
		case "CASEELSE":
			if hasElse {
				return nil, false
			}
			hasElse = true
			value, next, stop, ok := flowLiteralReturnBranch(lines, at+1)
			if !ok || stop != "ENDSELECT" || next != len(lines)-1 {
				return nil, false
			}
			for _, candidate := range flowSubtractIntervals([]flowRegionInterval{{flowRegionMinInt(), flowRegionMaxInt()}}, explicit) {
				regions = append(regions, ReturnRegion{candidate.min, candidate.max, value})
			}
			at = next
		case "ENDSELECT":
			return regions, hasElse && at == len(lines)-1 && len(explicit) != 0
		default:
			return nil, false
		}
	}
	return nil, false
}

func flowCaseRanges(clauses []flowir.CaseClauseIR) ([]flowRegionInterval, bool) {
	var ranges []flowRegionInterval
	for _, clause := range clauses {
		if clause.Comparison || len(clause.Values) == 0 || len(clause.Values) > 2 {
			return nil, false
		}
		if len(clause.Values) == 1 {
			value, ok := flowir.EvalOperandConst(clause.Values[0], nil)
			if !ok {
				return nil, false
			}
			ranges = append(ranges, flowRegionInterval{value, value})
			continue
		}
		minimum, minOK := flowir.EvalOperandConst(clause.Values[0], nil)
		maximum, maxOK := flowir.EvalOperandConst(clause.Values[1], nil)
		if !minOK || !maxOK || minimum > maximum {
			return nil, false
		}
		ranges = append(ranges, flowRegionInterval{minimum, maximum})
	}
	return ranges, len(ranges) != 0
}

type flowRegionInterval struct{ min, max int }

func flowReturnCondition(operand flowir.OperandIR, formal string) ([]flowRegionInterval, bool) {
	if !operand.Parsed || operand.Arena == nil || !operand.Arena.Contains(operand.Expression) {
		return nil, false
	}
	return flowReturnConditionExpr(operand.Arena, operand.Expression, formal)
}

func flowReturnConditionExpr(arena *flowir.Arena, id model.ExprID, formal string) ([]flowRegionInterval, bool) {
	if !arena.Contains(id) {
		return nil, false
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprName && flowFormalName(arena.SymbolValue(node.Symbol()), formal, arena.ArenaPolicy()) {
		return []flowRegionInterval{{flowRegionMinInt(), -1}, {1, flowRegionMaxInt()}}, true
	}
	if node.Kind == model.ExprUnary && arena.SymbolValue(node.Symbol()) == "!" {
		base, ok := flowReturnConditionExpr(arena, node.Left, formal)
		return flowSubtractIntervals([]flowRegionInterval{{flowRegionMinInt(), flowRegionMaxInt()}}, base), ok
	}
	if node.Kind != model.ExprBinary {
		return nil, false
	}
	left, right := node.Left, node.Right
	operator := arena.SymbolValue(node.Symbol())
	leftFormal := flowFormalOperand(flowir.ExprRef{Arena: arena, ID: left}.Operand(), formal)
	rightFormal := flowFormalOperand(flowir.ExprRef{Arena: arena, ID: right}.Operand(), formal)
	if leftFormal == rightFormal {
		return nil, false
	}
	constantID := right
	if rightFormal {
		constantID = left
		operator = invertFlowRegionOperator(operator)
	}
	value, valid := flowLiteralInteger(arena, constantID)
	if !valid {
		return nil, false
	}
	switch operator {
	case "==":
		return []flowRegionInterval{{value, value}}, true
	case "!=":
		return flowSubtractIntervals([]flowRegionInterval{{flowRegionMinInt(), flowRegionMaxInt()}}, []flowRegionInterval{{value, value}}), true
	case "<":
		if value == flowRegionMinInt() {
			return nil, true
		}
		return []flowRegionInterval{{flowRegionMinInt(), value - 1}}, true
	case "<=":
		return []flowRegionInterval{{flowRegionMinInt(), value}}, true
	case ">":
		if value == flowRegionMaxInt() {
			return nil, true
		}
		return []flowRegionInterval{{value + 1, flowRegionMaxInt()}}, true
	case ">=":
		return []flowRegionInterval{{value, flowRegionMaxInt()}}, true
	default:
		return nil, false
	}
}

func flowLiteralInteger(arena *flowir.Arena, id model.ExprID) (int, bool) {
	if arena == nil || !arena.Contains(id) {
		return 0, false
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprInteger {
		return node.Integer(), true
	}
	if node.Kind != model.ExprUnary {
		return 0, false
	}
	op := arena.SymbolValue(node.Symbol())
	child := arena.NodeAt(node.Left)
	if child.Kind != model.ExprInteger {
		return 0, false
	}
	if op == "+" {
		return child.Integer(), true
	}
	if op == "-" && child.Integer() != flowRegionMinInt() {
		return -child.Integer(), true
	}
	return 0, false
}

func flowLiteralValue(arena *flowir.Arena, id model.ExprID) (flowvalue.Value, bool) {
	if arena == nil || !arena.Contains(id) {
		return flowvalue.Unknown(), false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger:
		return flowvalue.Constant(node.Integer()), true
	case model.ExprUnary:
		if number, ok := flowLiteralInteger(arena, id); ok {
			return flowvalue.Constant(number), true
		}
		return flowvalue.Unknown(), false
	case model.ExprString:
		return flowvalue.Value{Kind: flowvalue.StringValue, Text: arena.SymbolValue(node.Symbol())}, true
	default:
		return flowvalue.Unknown(), false
	}
}

func invertFlowRegionOperator(operator string) string {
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

func ValidFlowReturnRegions(regions []ReturnRegion, stringReturn bool) bool {
	if len(regions) == 0 {
		return false
	}
	ordered := append([]ReturnRegion(nil), regions...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].min < ordered[j].min })
	for i, region := range ordered {
		want := flowvalue.IntervalValue
		if stringReturn {
			want = flowvalue.StringValue
		}
		if region.min > region.max || !region.value.Tracked() || region.value.Kind != want ||
			i > 0 && ordered[i-1].max >= region.min || i > 0 && ordered[i-1].value.Kind != region.value.Kind {
			return false
		}
	}
	return true
}

func flowIntersectIntervals(left, right []flowRegionInterval) []flowRegionInterval {
	var result []flowRegionInterval
	for _, a := range left {
		for _, b := range right {
			minimum, maximum := flowRegionMax(a.min, b.min), flowRegionMin(a.max, b.max)
			if minimum <= maximum {
				result = append(result, flowRegionInterval{minimum, maximum})
			}
		}
	}
	return result
}

func flowSubtractIntervals(base, cuts []flowRegionInterval) []flowRegionInterval {
	result := append([]flowRegionInterval(nil), base...)
	for _, cut := range cuts {
		var next []flowRegionInterval
		for _, current := range result {
			if cut.max < current.min || cut.min > current.max {
				next = append(next, current)
				continue
			}
			if cut.min > current.min {
				next = append(next, flowRegionInterval{current.min, cut.min - 1})
			}
			if cut.max < current.max {
				next = append(next, flowRegionInterval{cut.max + 1, current.max})
			}
		}
		result = next
	}
	return result
}

func flowIntervalsOverlap(left, right flowRegionInterval) bool {
	return left.min <= right.max && right.min <= left.max
}

func flowRegionMinInt() int { return -int(^uint(0)>>1) - 1 }
func flowRegionMaxInt() int { return int(^uint(0) >> 1) }
func flowRegionMin(left, right int) int {
	if left < right {
		return left
	}
	return right
}
func flowRegionMax(left, right int) int {
	if left > right {
		return left
	}
	return right
}
