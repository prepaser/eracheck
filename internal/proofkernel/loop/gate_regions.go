package loop

import (
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
	"math"
	"sort"
	"strings"
)

type ReturnRegion struct {
	Min, Max int
	Value    value.Value
}
type returnRegionLine struct {
	command string
	operand string
}

type regionInterval struct{ min, max int }

func compileIfReturnRegions(lines []returnRegionLine, formal string, policy policy.NamePolicy) ([]ReturnRegion, bool) {
	if len(lines) < 5 || lines[0].command != "IF" {
		return nil, false
	}
	at := 1
	remaining := []regionInterval{{min: returnRegionMinInt(), max: returnRegionMaxInt()}}
	var regions []ReturnRegion
	for {
		condition := lines[at-1].operand
		trueIntervals, valid := returnRegionCondition(condition, formal, policy)
		if !valid {
			return nil, false
		}
		branch, next, stop, valid := literalReturnBranch(lines, at)
		if !valid {
			return nil, false
		}
		for _, interval := range intersectIntervals(remaining, trueIntervals) {
			regions = append(regions, ReturnRegion{Min: interval.min, Max: interval.max, Value: branch})
		}
		remaining = subtractIntervals(remaining, trueIntervals)
		if stop == "ELSEIF" {
			if next >= len(lines) || lines[next].command != "ELSEIF" {
				return nil, false
			}
			at = next + 1
			continue
		}
		if stop != "ELSE" || next >= len(lines) || lines[next].command != "ELSE" {
			return nil, false
		}
		elseValue, end, _, valid := literalReturnBranch(lines, next+1)
		if !valid || end >= len(lines) || lines[end].command != "ENDIF" || end != len(lines)-1 {
			return nil, false
		}
		for _, interval := range remaining {
			regions = append(regions, ReturnRegion{Min: interval.min, Max: interval.max, Value: elseValue})
		}
		return regions, true
	}
}

func literalReturnBranch(lines []returnRegionLine, at int) (result value.Value, next int, stop string, ok bool) {
	if at < 0 || at >= len(lines) || lines[at].command != "RETURNF" {
		return value.Unknown(), 0, "", false
	}
	result, ok = returnRegionLiteral(lines[at].operand)
	if !ok || at+1 >= len(lines) {
		return value.Unknown(), 0, "", false
	}
	stop = lines[at+1].command
	return result, at + 1, stop, true
}

func compileSelectReturnRegions(lines []returnRegionLine, formal string, policy policy.NamePolicy) ([]ReturnRegion, bool) {
	if len(lines) < 5 || lines[0].command != "SELECTCASE" || !returnRegionFormal(lines[0].operand, formal, policy) {
		return nil, false
	}
	at := 1
	var regions []ReturnRegion
	var explicit []regionInterval
	hasElse := false
	for at < len(lines) {
		line := lines[at]
		switch line.command {
		case "CASE":
			if hasElse {
				return nil, false
			}
			ranges, ok := parseReturnCaseRanges(line.operand)
			if !ok {
				return nil, false
			}
			for _, candidate := range ranges {
				for _, prior := range explicit {
					if intervalsOverlap(candidate, prior) {
						return nil, false
					}
				}
				explicit = append(explicit, candidate)
			}
			value, next, stop, ok := literalReturnBranch(lines, at+1)
			if !ok || stop != "CASE" && stop != "CASEELSE" && stop != "ENDSELECT" {
				return nil, false
			}
			for _, candidate := range ranges {
				regions = append(regions, ReturnRegion{Min: candidate.min, Max: candidate.max, Value: value})
			}
			at = next
		case "CASEELSE":
			if hasElse {
				return nil, false
			}
			hasElse = true
			value, next, stop, ok := literalReturnBranch(lines, at+1)
			if !ok || stop != "ENDSELECT" || next != len(lines)-1 {
				return nil, false
			}
			for _, candidate := range subtractIntervals([]regionInterval{{min: returnRegionMinInt(), max: returnRegionMaxInt()}}, explicit) {
				regions = append(regions, ReturnRegion{Min: candidate.min, Max: candidate.max, Value: value})
			}
			at = next
		case "ENDSELECT":
			return regions, hasElse && at == len(lines)-1 && len(explicit) > 0
		default:
			return nil, false
		}
	}
	return nil, false
}

func parseGateExpression(text string, names policy.NamePolicy) (syntax.Ref, bool) {
	return syntax.Parse(syntax.NewArena(), strings.TrimSpace(text), names, policy.DefaultSyntaxPolicy())
}
func returnRegionFormal(text, formal string, names policy.NamePolicy) bool {
	expr, ok := parseGateExpression(text, names)
	return ok && expr.Kind() == syntax.Identifier && returnRegionNameMatches(expr.Symbol(), formal, names)
}
func returnRegionLiteral(text string) (value.Value, bool) {
	expr, ok := parseGateExpression(text, policy.DefaultNamePolicy())
	if !ok {
		return value.Unknown(), false
	}
	if expr.Kind() == syntax.String {
		return value.String(expr.Symbol()), true
	}
	n, ok := returnRegionIntegerExpr(expr)
	if !ok {
		return value.Unknown(), false
	}
	return value.Constant(n), true
}
func strictIntegerLiteral(text string) (int, bool) {
	expr, ok := parseGateExpression(text, policy.DefaultNamePolicy())
	if !ok {
		return 0, false
	}
	return returnRegionIntegerExpr(expr)
}
func returnRegionIntegerExpr(expr syntax.Ref) (int, bool) {
	if expr.Kind() == syntax.Integer {
		return expr.Value(), true
	}
	if expr.Kind() != syntax.Unary || expr.Symbol() != "+" && expr.Symbol() != "-" {
		return 0, false
	}
	child := expr.Child(expr.Node().Left)
	if child.Kind() != syntax.Integer {
		return 0, false
	}
	if expr.Symbol() == "+" {
		return child.Value(), true
	}
	if child.Value() == math.MinInt {
		return 0, false
	}
	return -child.Value(), true
}
func parseReturnCaseRanges(source string) ([]regionInterval, bool) {
	parts := strings.Split(source, ",")
	if len(parts) == 0 {
		return nil, false
	}
	result := make([]regionInterval, 0, len(parts))
	for _, raw := range parts {
		fields := strings.Fields(raw)
		if len(fields) == 1 {
			value, ok := strictIntegerLiteral(fields[0])
			if !ok {
				return nil, false
			}
			result = append(result, regionInterval{value, value})
			continue
		}
		if len(fields) != 3 || strings.ToUpper(fields[1]) != "TO" {
			return nil, false
		}
		minimum, okMin := strictIntegerLiteral(fields[0])
		maximum, okMax := strictIntegerLiteral(fields[2])
		if !okMin || !okMax || minimum > maximum {
			return nil, false
		}
		result = append(result, regionInterval{minimum, maximum})
	}
	return result, true
}

func returnRegionCondition(text, formal string, names policy.NamePolicy) ([]regionInterval, bool) {
	expr, ok := parseGateExpression(text, names)
	if !ok {
		return nil, false
	}
	return returnRegionConditionExpr(expr, formal, names)
}
func returnRegionConditionExpr(expr syntax.Ref, formal string, names policy.NamePolicy) ([]regionInterval, bool) {
	if expr.Kind() == syntax.Identifier && returnRegionNameMatches(expr.Symbol(), formal, names) {
		return []regionInterval{{math.MinInt, -1}, {1, math.MaxInt}}, true
	}
	if expr.Kind() == syntax.Unary && expr.Symbol() == "!" {
		all, ok := returnRegionConditionExpr(expr.Child(expr.Node().Left), formal, names)
		return subtractIntervals([]regionInterval{{math.MinInt, math.MaxInt}}, all), ok
	}
	if expr.Kind() != syntax.Binary {
		return nil, false
	}
	left, right := expr.Child(expr.Node().Left), expr.Child(expr.Node().Right)
	op := expr.Symbol()
	l := left.Kind() == syntax.Identifier && returnRegionNameMatches(left.Symbol(), formal, names)
	r := right.Kind() == syntax.Identifier && returnRegionNameMatches(right.Symbol(), formal, names)
	if l == r {
		return nil, false
	}
	constant := right
	if r {
		constant = left
		op = invertRegionOperator(op)
	}
	n, ok := returnRegionIntegerExpr(constant)
	if !ok {
		return nil, false
	}
	intervals, ok := CounterRelation(op, n)
	result := make([]regionInterval, len(intervals))
	for i, v := range intervals {
		result[i] = regionInterval{v.Lo, v.Hi}
	}
	return result, ok
}
func returnRegionNameMatches(name, formal string, names policy.NamePolicy) bool {
	name, nameOK := names.Normalize(policy.NameVariables, name)
	formal, formalOK := names.Normalize(policy.NameVariables, formal)
	if !nameOK || !formalOK {
		return false
	}
	if name == formal {
		return true
	}
	return strings.HasSuffix(formal, ":0") && name == strings.TrimSuffix(formal, ":0")
}

func invertRegionOperator(operator string) string {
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

func validReturnRegions(regions []ReturnRegion, stringReturn bool) bool {
	if len(regions) == 0 {
		return false
	}
	ordered := append([]ReturnRegion(nil), regions...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Min < ordered[j].Min })
	for i, region := range ordered {
		want := value.IntegerValue
		if stringReturn {
			want = value.StringValue
		}
		if region.Min > region.Max || !region.Value.Tracked() || region.Value.Kind != want ||
			i > 0 && ordered[i-1].Max >= region.Min || i > 0 && ordered[i-1].Value.Kind != region.Value.Kind {
			return false
		}
	}
	return true
}

func intersectIntervals(a, b []regionInterval) []regionInterval {
	var out []regionInterval
	for _, x := range a {
		for _, y := range b {
			lo, hi := max(x.min, y.min), min(x.max, y.max)
			if lo <= hi {
				out = append(out, regionInterval{lo, hi})
			}
		}
	}
	return out
}
func subtractIntervals(a, b []regionInterval) []regionInterval {
	x := make([]Interval, len(a))
	y := make([]Interval, len(b))
	for i, v := range a {
		x[i] = Interval{v.min, v.max}
	}
	for i, v := range b {
		y[i] = Interval{v.min, v.max}
	}
	z := SubtractIntervals(x, y)
	out := make([]regionInterval, len(z))
	for i, v := range z {
		out[i] = regionInterval{v.Lo, v.Hi}
	}
	return out
}
func intervalsOverlap(a, b regionInterval) bool { return a.min <= b.max && b.min <= a.max }
func returnRegionMinInt() int                   { return math.MinInt }
func returnRegionMaxInt() int                   { return math.MaxInt }
