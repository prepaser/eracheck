package loop

import (
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	val "github.com/prepaser/eracheck/internal/proofkernel/value"
	"math"
)

type forExecutionGateResolver struct {
	source                     *Source
	checked                    map[string]bool
	gates                      map[string]ReturnRegionsGate
	locals                     map[string]bool
	monotoneFlags              map[string]bool
	firstIteration             int
	pureFormDepth              int
	arrayEvidence              map[string]source.ArrayDeclarationWitness
	domain                     []Interval
	allowUnreachableStatements bool
}

func newForExecutionGateResolver(source *Source) *forExecutionGateResolver {
	return &forExecutionGateResolver{source: source, checked: map[string]bool{}, gates: map[string]ReturnRegionsGate{}}
}

func forExecutionNameKey(resolver *forExecutionGateResolver, namespace policy.NameNamespace, name string) (string, bool) {
	policy := policy.DefaultNamePolicy()
	if resolver != nil && resolver.source != nil {
		policy = resolver.source.NamePolicy
	}
	return policy.Normalize(namespace, name)
}

func (r *forExecutionGateResolver) gate(name string) (ReturnRegionsGate, bool) {
	if r == nil || r.source == nil {
		return ReturnRegionsGate{}, false
	}
	var ok bool
	name, ok = r.source.NamePolicy.Normalize(policy.NameFunctions, name)
	if !ok || name == "" {
		return ReturnRegionsGate{}, false
	}
	if !r.checked[name] {
		gate, valid := r.source.ProjectReturnRegionGate(name)
		r.checked[name] = true
		if valid && gate.Valid() && regionsCoverIntegerDomain(gate.regions) {
			r.gates[name] = gate
		}
	}
	gate, ok := r.gates[name]
	return gate, ok
}

func forExecutionConditionWithResolver(expr syntax.Ref, counter string, resolver *forExecutionGateResolver) bool {
	domain := []Interval{{math.MinInt, math.MaxInt}}
	if resolver != nil && len(resolver.domain) != 0 {
		domain = resolver.domain
	}
	_, _, ok := forExecutionBooleanDomains(expr, counter, domain, resolver)
	return ok
}

func forExecutionConditionCertain(expr syntax.Ref, counter string, resolver *forExecutionGateResolver) bool {
	if !expr.Valid() {
		return false
	}
	if value, ok := evalSourceConstant(expr); ok && value.Constant() && value.Kind == val.IntegerValue {
		return true
	}
	n := expr.Node()
	switch n.Kind {
	case syntax.Identifier:
		name, nameOK := forExecutionNameKey(resolver, policy.NameVariables, expr.Symbol())
		counterName, counterOK := forExecutionNameKey(resolver, policy.NameVariables, counter)
		return nameOK && counterOK && (name == counterName || resolver != nil && resolver.monotoneFlags[name])
	case syntax.Unary:
		return expr.Symbol() == "!" && forExecutionConditionCertain(expr.Child(n.Left), counter, resolver)
	case syntax.Binary:
		if op := expr.Symbol(); contracts.BinaryFor(op).Lazy {
			return forExecutionConditionCertain(expr.Child(n.Left), counter, resolver) &&
				forExecutionConditionCertain(expr.Child(n.Right), counter, resolver)
		}
		if !isForExecutionRelation(expr.Symbol()) {
			return false
		}
		if resolver != nil {
			if _, _, ok := forExecutionFlagBooleanDomains(expr, resolver); ok {
				return true
			}
		}
		_, ok := forExecutionComparisonIntervals(expr, counter, resolver)
		if !ok && resolver != nil && len(resolver.domain) != 0 {
			_, _, ok = forExecutionModuloDomains(expr, counter, resolver.domain, resolver)
		}
		return ok
	case syntax.Conditional:
		return forExecutionConditionCertain(expr.Child(n.Left), counter, resolver) &&
			forExecutionConditionCertain(expr.Child(n.Right), counter, resolver) &&
			forExecutionConditionCertain(expr.Child(n.Third), counter, resolver)
	default:
		return false
	}
}

func forExecutionBooleanDomains(expr syntax.Ref, counter string, domain []Interval, resolver *forExecutionGateResolver) ([]Interval, []Interval, bool) {
	domain = NormalizeIntervals(append([]Interval(nil), domain...))
	if len(domain) == 0 {
		return nil, nil, true
	}
	if !expr.Valid() {
		return nil, nil, false
	}
	n := expr.Node()
	if n.Kind == syntax.Unary && expr.Symbol() == "!" {
		truth, falsity, ok := forExecutionBooleanDomains(expr.Child(n.Left), counter, domain, resolver)
		return falsity, truth, ok
	}
	if n.Kind == syntax.Conditional {
		condition := expr.Child(n.Left)
		conditionTrue, conditionFalse, ok := forExecutionBooleanDomains(condition, counter, domain, resolver)
		if !ok {
			return nil, nil, false
		}
		thenTrue, thenFalse, ok := forExecutionBooleanDomains(expr.Child(n.Right), counter, conditionTrue, resolver)
		if !ok {
			return nil, nil, false
		}
		elseTrue, elseFalse, ok := forExecutionBooleanDomains(expr.Child(n.Third), counter, conditionFalse, resolver)
		if !ok {
			return nil, nil, false
		}
		return NormalizeIntervals(append(thenTrue, elseTrue...)), NormalizeIntervals(append(thenFalse, elseFalse...)), true
	}
	if n.Kind == syntax.Binary {
		switch expr.Symbol() {
		case "&&":
			leftTrue, leftFalse, ok := forExecutionBooleanDomains(expr.Child(n.Left), counter, domain, resolver)
			if !ok {
				return nil, nil, false
			}
			rightTrue, rightFalse, ok := forExecutionBooleanDomains(expr.Child(n.Right), counter, leftTrue, resolver)
			if !ok {
				return nil, nil, false
			}
			return rightTrue, NormalizeIntervals(append(leftFalse, rightFalse...)), true
		case "||":
			leftTrue, leftFalse, ok := forExecutionBooleanDomains(expr.Child(n.Left), counter, domain, resolver)
			if !ok {
				return nil, nil, false
			}
			rightTrue, rightFalse, ok := forExecutionBooleanDomains(expr.Child(n.Right), counter, leftFalse, resolver)
			if !ok {
				return nil, nil, false
			}
			return NormalizeIntervals(append(leftTrue, rightTrue...)), rightFalse, true
		case "!&":
			leftTrue, leftFalse, ok := forExecutionBooleanDomains(expr.Child(n.Left), counter, domain, resolver)
			if !ok {
				return nil, nil, false
			}
			rightTrue, rightFalse, ok := forExecutionBooleanDomains(expr.Child(n.Right), counter, leftTrue, resolver)
			if !ok {
				return nil, nil, false
			}
			return NormalizeIntervals(append(leftFalse, rightFalse...)), rightTrue, true
		case "!|":
			leftTrue, leftFalse, ok := forExecutionBooleanDomains(expr.Child(n.Left), counter, domain, resolver)
			if !ok {
				return nil, nil, false
			}
			rightTrue, rightFalse, ok := forExecutionBooleanDomains(expr.Child(n.Right), counter, leftFalse, resolver)
			if !ok {
				return nil, nil, false
			}
			return rightFalse, NormalizeIntervals(append(leftTrue, rightTrue...)), true
		}
	}
	if n.Kind == syntax.Binary && isForExecutionRelation(expr.Symbol()) {
		if truth, falsity, ok := forExecutionFlagBooleanDomains(expr, resolver); ok {
			return IntersectIntervals(domain, truth), IntersectIntervals(domain, falsity), true
		}
	}
	if value, ok := evalSourceConstant(expr); ok && value.Constant() && value.Kind == val.IntegerValue {
		if value.Min != 0 {
			return domain, nil, true
		}
		return nil, domain, true
	}
	if n.Kind == syntax.Identifier {
		name, nameOK := forExecutionNameKey(resolver, policy.NameVariables, expr.Symbol())
		counterName, counterOK := forExecutionNameKey(resolver, policy.NameVariables, counter)
		if !nameOK || !counterOK {
			return nil, nil, false
		}
		if name == counterName {
			truth := IntersectIntervals(domain, []Interval{{math.MinInt, -1}, {1, math.MaxInt}})
			falsity := IntersectIntervals(domain, []Interval{{0, 0}})
			return truth, falsity, true
		}
		if resolver != nil && resolver.monotoneFlags[name] {
			truth := append([]Interval(nil), domain...)
			if first := resolver.firstIteration; first >= math.MinInt && first <= math.MaxInt {
				truth = SubtractIntervals(truth, []Interval{{first, first}})
			}
			// A monotone flag may remain false when its guarded assignment is
			// skipped. Its false domain therefore stays conservative.
			return truth, append([]Interval(nil), domain...), true
		}
	}
	if n.Kind == syntax.Binary && isForExecutionRelation(expr.Symbol()) {
		if truth, ok := forExecutionComparisonIntervals(expr, counter, resolver); ok {
			return IntersectIntervals(domain, truth), SubtractIntervals(domain, truth), true
		}
	}
	if truth, falsity, ok := forExecutionModuloDomains(expr, counter, domain, resolver); ok {
		return truth, falsity, true
	}
	if forExecutionExpressionNoEffects(expr, counter, resolver) {
		return append([]Interval(nil), domain...), append([]Interval(nil), domain...), true
	}
	return nil, nil, false
}

func forExecutionComparisonIntervals(expr syntax.Ref, counter string, resolver *forExecutionGateResolver) ([]Interval, bool) {
	n := expr.Node()
	left, right := expr.Child(n.Left), expr.Child(n.Right)
	operator := expr.Symbol()
	if resolver != nil {
		leftName, leftNameOK := forExecutionNameKey(resolver, policy.NameVariables, left.Symbol())
		if left.Node().Kind == syntax.Identifier && leftNameOK && resolver.monotoneFlags[leftName] {
			if value, ok := evalSourceConstant(right); ok && value.Constant() && value.Kind == val.IntegerValue {
				return forExecutionFlagRelationIntervals(operator, int(value.Min), resolver)
			}
		}
		rightName, rightNameOK := forExecutionNameKey(resolver, policy.NameVariables, right.Symbol())
		if right.Node().Kind == syntax.Identifier && rightNameOK && resolver.monotoneFlags[rightName] {
			if value, ok := evalSourceConstant(left); ok && value.Constant() && value.Kind == val.IntegerValue {
				return forExecutionFlagRelationIntervals(invertReturnRegionRelation(operator), int(value.Min), resolver)
			}
		}
	}
	if left.Node().Kind == syntax.Call {
		return forExecutionReturnGateIntervals(left, right, operator, counter, resolver)
	}
	if right.Node().Kind == syntax.Call {
		return forExecutionReturnGateIntervals(right, left, invertReturnRegionRelation(operator), counter, resolver)
	}
	leftName, leftNameOK := forExecutionNameKey(resolver, policy.NameVariables, left.Symbol())
	counterName, counterNameOK := forExecutionNameKey(resolver, policy.NameVariables, counter)
	if !leftNameOK || !counterNameOK || left.Node().Kind != syntax.Identifier || leftName != counterName {
		left, right = right, left
		operator = invertReturnRegionRelation(operator)
		leftName, leftNameOK = forExecutionNameKey(resolver, policy.NameVariables, left.Symbol())
	}
	if !leftNameOK || left.Node().Kind != syntax.Identifier || leftName != counterName {
		return nil, false
	}
	constant, ok := evalSourceConstant(right)
	if !ok || !constant.Constant() || constant.Kind != val.IntegerValue {
		return nil, false
	}
	return CounterRelation(operator, int(constant.Min))
}

func forExecutionFlagRelationIntervals(operator string, constant int, resolver *forExecutionGateResolver) ([]Interval, bool) {
	all := []Interval{{math.MinInt, math.MaxInt}}
	after := append([]Interval(nil), all...)
	after = SubtractIntervals(after, []Interval{{resolver.firstIteration, resolver.firstIteration}})
	predicate := func(value int) bool {
		switch operator {
		case "==":
			return value == constant
		case "!=":
			return value != constant
		case "<":
			return value < constant
		case "<=":
			return value <= constant
		case ">":
			return value > constant
		case ">=":
			return value >= constant
		default:
			return false
		}
	}
	truth := []Interval(nil)
	if predicate(0) {
		truth = append(truth, all...)
	}
	if predicate(1) {
		truth = append(truth, after...)
	}
	return NormalizeIntervals(truth), true
}

func forExecutionFlagBooleanDomains(expr syntax.Ref, resolver *forExecutionGateResolver) ([]Interval, []Interval, bool) {
	if resolver == nil || !expr.Valid() || expr.Node().Kind != syntax.Binary {
		return nil, nil, false
	}
	left, right := expr.Child(expr.Node().Left), expr.Child(expr.Node().Right)
	operator := expr.Symbol()
	constant := 0
	leftName, leftNameOK := forExecutionNameKey(resolver, policy.NameVariables, left.Symbol())
	if left.Node().Kind == syntax.Identifier && leftNameOK && resolver.monotoneFlags[leftName] {
		value, ok := evalSourceConstant(right)
		if !ok || !value.Constant() || value.Kind != val.IntegerValue {
			return nil, nil, false
		}
		constant = int(value.Min)
	} else if rightName, rightNameOK := forExecutionNameKey(resolver, policy.NameVariables, right.Symbol()); right.Node().Kind == syntax.Identifier && rightNameOK && resolver.monotoneFlags[rightName] {
		value, ok := evalSourceConstant(left)
		if !ok || !value.Constant() || value.Kind != val.IntegerValue {
			return nil, nil, false
		}
		constant, operator = int(value.Min), invertReturnRegionRelation(operator)
	} else {
		return nil, nil, false
	}
	all := []Interval{{math.MinInt, math.MaxInt}}
	after := SubtractIntervals(append([]Interval(nil), all...), []Interval{{resolver.firstIteration, resolver.firstIteration}})
	match := func(value int) bool {
		switch operator {
		case "==":
			return value == constant
		case "!=":
			return value != constant
		case "<":
			return value < constant
		case "<=":
			return value <= constant
		case ">":
			return value > constant
		case ">=":
			return value >= constant
		default:
			return false
		}
	}
	build := func(want bool) []Interval {
		result := []Interval(nil)
		if match(0) == want {
			result = append(result, all...)
		}
		if match(1) == want {
			result = append(result, after...)
		}
		return NormalizeIntervals(result)
	}
	return build(true), build(false), true
}

func forExecutionReturnGateIntervals(call, literal syntax.Ref, operator, counter string, resolver *forExecutionGateResolver) ([]Interval, bool) {
	if call.Node().Count != 1 || syntax.ExpressionCallCount(literal) != 0 {
		return nil, false
	}
	gate, ok := resolver.gate(call.Symbol())
	if !ok || !regionsCoverIntegerDomain(gate.regions) {
		return nil, false
	}
	value, constant := regionConstant(literal)
	if !constant || value.Kind != val.StringValue && value.Kind != val.IntegerValue {
		return nil, false
	}
	actual := call.Arg(0)
	offset, ok := regionAffineOffset(actual, counter, actual.Policy())
	if !ok || offset != 0 {
		return nil, false
	}
	var selected []Interval
	for _, region := range gate.regions {
		result, valid := returnRegionValueCompare(region.Value, operator, value)
		if !valid {
			return nil, false
		}
		if !result {
			continue
		}
		minimum, minOK := val.CheckedSub(region.Min, offset)
		maximum, maxOK := val.CheckedSub(region.Max, offset)
		if !minOK || !maxOK {
			return nil, false
		}
		selected = append(selected, Interval{minimum, maximum})
	}
	return NormalizeIntervals(selected), true
}

func returnRegionValueCompare(v val.Value, operator string, other val.Value) (bool, bool) {
	if v.Kind != other.Kind {
		return false, false
	}
	if v.Kind == val.StringValue {
		switch operator {
		case "==":
			return v.Text == other.Text, true
		case "!=":
			return v.Text != other.Text, true
		default:
			return false, false
		}
	}
	if v.Kind != val.IntegerValue || !v.Constant() || !other.Constant() {
		return false, false
	}
	switch operator {
	case "==":
		return v.Min == other.Min, true
	case "!=":
		return v.Min != other.Min, true
	case "<":
		return v.Min < other.Min, true
	case "<=":
		return v.Min <= other.Min, true
	case ">":
		return v.Min > other.Min, true
	case ">=":
		return v.Min >= other.Min, true
	default:
		return false, false
	}
}

func isForExecutionRelation(operator string) bool {
	switch operator {
	case "==", "!=", "<", "<=", ">", ">=":
		return true
	default:
		return false
	}
}

func forExecutionSupported(expr syntax.Ref, counter string, domain []Interval, resolver *forExecutionGateResolver) bool {
	if len(domain) == 0 {
		return true
	}
	if !expr.Valid() {
		return false
	}
	n := expr.Node()
	switch n.Kind {
	case syntax.Integer, syntax.String, syntax.Identifier:
		return true
	case syntax.Unary:
		return forExecutionSupported(expr.Child(n.Left), counter, domain, resolver)
	case syntax.Binary:
		left, right := expr.Child(n.Left), expr.Child(n.Right)
		if op := expr.Symbol(); contracts.BinaryFor(op).Lazy {
			if !forExecutionSupported(left, counter, domain, resolver) {
				return false
			}
			truth, falsity, ok := forExecutionBooleanDomains(left, counter, domain, resolver)
			if !ok {
				return false
			}
			if expr.Symbol() == "&&" || expr.Symbol() == "!&" {
				return forExecutionSupported(right, counter, truth, resolver)
			}
			return forExecutionSupported(right, counter, falsity, resolver)
		}
		if contracts.BinaryFor(expr.Symbol()).DivisorFirst {
			return false
		}
		return forExecutionSupported(left, counter, domain, resolver) && forExecutionSupported(right, counter, domain, resolver)
	case syntax.Conditional:
		condition := expr.Child(n.Left)
		if !forExecutionSupported(condition, counter, domain, resolver) {
			return false
		}
		truth, falsity, ok := forExecutionBooleanDomains(condition, counter, domain, resolver)
		return ok && forExecutionSupported(expr.Child(n.Right), counter, truth, resolver) &&
			forExecutionSupported(expr.Child(n.Third), counter, falsity, resolver)
	case syntax.Array:
		for i := range int(n.Count) {
			if !forExecutionSupported(expr.Arg(i), counter, domain, resolver) {
				return false
			}
		}
		return true
	case syntax.Call:
		gate, ok := resolver.gate(expr.Symbol())
		if !ok || !regionsCoverIntegerDomain(gate.regions) || n.Count != 1 {
			return false
		}
		offset, ok := regionAffineOffset(expr.Arg(0), counter, expr.Arg(0).Policy())
		return ok && offset == 0
	default:
		return false
	}
}

func forExecutionTotal(expr, target syntax.Ref, counter string, array source.ArrayDeclarationWitness, domain []Interval, resolver *forExecutionGateResolver) bool {
	if len(domain) == 0 || expr == target {
		return true
	}
	if !expr.Valid() {
		return false
	}
	n := expr.Node()
	switch n.Kind {
	case syntax.Integer, syntax.String, syntax.Identifier:
		return true
	case syntax.Unary:
		return forExecutionTotal(expr.Child(n.Left), target, counter, array, domain, resolver)
	case syntax.Binary:
		left, right := expr.Child(n.Left), expr.Child(n.Right)
		if !forExecutionTotal(left, target, counter, array, domain, resolver) {
			return false
		}
		if op := expr.Symbol(); contracts.BinaryFor(op).Lazy {
			truth, falsity, ok := forExecutionBooleanDomains(left, counter, domain, resolver)
			if !ok {
				return forExecutionContains(left, target) && forExecutionTotal(right, target, counter, array, domain, resolver)
			}
			if expr.Symbol() == "&&" || expr.Symbol() == "!&" {
				return forExecutionTotal(right, target, counter, array, truth, resolver)
			}
			return forExecutionTotal(right, target, counter, array, falsity, resolver)
		}
		if contracts.BinaryFor(expr.Symbol()).DivisorFirst {
			return false
		}
		return forExecutionTotal(right, target, counter, array, domain, resolver)
	case syntax.Conditional:
		condition := expr.Child(n.Left)
		if !forExecutionTotal(condition, target, counter, array, domain, resolver) {
			return false
		}
		truth, falsity, ok := forExecutionBooleanDomains(condition, counter, domain, resolver)
		if !ok {
			return forExecutionContains(condition, target) &&
				forExecutionTotal(expr.Child(n.Right), target, counter, array, domain, resolver) &&
				forExecutionTotal(expr.Child(n.Third), target, counter, array, domain, resolver)
		}
		then, otherwise := expr.Child(n.Right), expr.Child(n.Third)
		thenHas, elseHas := forExecutionContains(then, target), forExecutionContains(otherwise, target)
		if !thenHas && !elseHas {
			return forExecutionTotal(then, target, counter, array, truth, resolver) &&
				forExecutionTotal(otherwise, target, counter, array, falsity, resolver)
		}
		return (!thenHas || forExecutionTotal(then, target, counter, array, truth, resolver)) &&
			(!elseHas || forExecutionTotal(otherwise, target, counter, array, falsity, resolver))
	case syntax.Array:
		arrayName, arrayNameOK := forExecutionNameKey(resolver, policy.NameVariables, expr.Symbol())
		declaredName, declaredNameOK := forExecutionNameKey(resolver, policy.NameVariables, array.Name)
		if !arrayNameOK || !declaredNameOK || arrayName == "" || declaredName == "" {
			return false
		}
		if arrayName != declaredName {
			if resolver == nil || resolver.arrayEvidence == nil {
				return false
			}
			other, ok := resolver.arrayEvidence[arrayName]
			if !ok {
				return false
			}
			return forExecutionTotal(expr, target, counter, other, domain, resolver)
		}
		if len(array.Dimensions) > 1 || n.Count != 1 || array.Size <= 0 {
			return false
		}
		index := expr.Arg(0)
		if !forExecutionTotal(index, target, counter, array, domain, resolver) {
			return false
		}
		counterName, known := forExecutionNameKey(resolver, policy.NameVariables, counter)
		for _, span := range domain {
			result := syntax.EvaluateResolved(index, func(ref syntax.Ref) (val.Value, bool) {
				name, ok := forExecutionNameKey(resolver, policy.NameVariables, ref.Symbol())
				return val.Interval(span.Lo, span.Hi), ref.Kind() == syntax.Identifier && known && ok && name == counterName
			})
			v := result.Value
			if result.State != syntax.ConstantKnown || v.Kind != val.IntegerValue || !v.Known() || v.Min < 0 || v.Max >= array.Size {
				return false
			}
		}
		return true
	case syntax.Call:
		for i := range int(n.Count) {
			argument := expr.Arg(i)
			if !forExecutionTotal(argument, target, counter, array, domain, resolver) {
				return false
			}
		}
		if !forExecutionSupported(expr, counter, domain, resolver) {
			return false
		}
		return true
	default:
		return false
	}
}

func forExecutionContains(expr, target syntax.Ref) bool {
	if !expr.Valid() || !target.Valid() {
		return false
	}
	if expr == target {
		return true
	}
	n := expr.Node()
	switch n.Kind {
	case syntax.Unary:
		return forExecutionContains(expr.Child(n.Left), target)
	case syntax.Binary:
		return forExecutionContains(expr.Child(n.Left), target) || forExecutionContains(expr.Child(n.Right), target)
	case syntax.Conditional:
		return forExecutionContains(expr.Child(n.Left), target) || forExecutionContains(expr.Child(n.Right), target) ||
			forExecutionContains(expr.Child(n.Third), target)
	case syntax.Array, syntax.Call:
		for i := range int(n.Count) {
			if forExecutionContains(expr.Arg(i), target) {
				return true
			}
		}
	}
	return false
}

func forExecutionRestTotalWithDomain(expr, target syntax.Ref, counter string, array source.ArrayDeclarationWitness, domain []Interval, resolver *forExecutionGateResolver) bool {
	return forExecutionTotal(expr, target, counter, array, domain, resolver)
}

func forExecutionModuloDomains(condition syntax.Ref, counter string, domain []Interval, resolver *forExecutionGateResolver) ([]Interval, []Interval, bool) {
	if resolver == nil || resolver.source == nil || condition.Kind() != syntax.Binary || !isForExecutionRelation(condition.Symbol()) {
		return nil, nil, false
	}
	n := condition.Node()
	left, right := condition.Child(n.Left), condition.Child(n.Right)
	if right.Kind() == syntax.Binary && right.Symbol() == "%" {
		left, right = right, left
	}
	if left.Kind() != syntax.Binary || left.Symbol() != "%" || right.Kind() != syntax.Integer {
		return nil, nil, false
	}
	mod := left.Node()
	variable, divisor := left.Child(mod.Left), left.Child(mod.Right)
	if variable.Kind() != syntax.Identifier || divisor.Kind() != syntax.Integer || divisor.Value() == 0 {
		return nil, nil, false
	}
	a, ao := forExecutionNameKey(resolver, policy.NameVariables, variable.Symbol())
	b, bo := forExecutionNameKey(resolver, policy.NameVariables, counter)
	if !ao || !bo || a != b {
		return nil, nil, false
	}
	var yes, no []Interval
	for _, span := range domain {
		if span.Lo > span.Hi || uint(span.Hi)-uint(span.Lo) > 4096 {
			return nil, nil, false
		}
		for i := span.Lo; ; i++ {
			result, state := syntax.EvaluateConstant(condition, map[string]int{a: i}, resolver.source.NamePolicy)
			if state != syntax.ConstantKnown || !result.Constant() {
				return nil, nil, false
			}
			if result.Min != 0 {
				yes = append(yes, Interval{i, i})
			} else {
				no = append(no, Interval{i, i})
			}
			if i == span.Hi {
				break
			}
		}
	}
	return NormalizeIntervals(yes), NormalizeIntervals(no), true
}
