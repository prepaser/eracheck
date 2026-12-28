package loop

import (
	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func (s Scope) CertifiesUnreachableIteration() bool {
	if s.source == nil {
		return false
	}
	key := repeatedLoopKey{header: s.span.header, policy: s.source.NamePolicy.Revision()}
	s.source.mu.Lock()
	cached := s.source.repeatedUnreachable[key][s.access]
	s.source.mu.Unlock()
	if cached {
		return true
	}
	conditional := false
	for _, line := range s.source.lines[s.span.header+1 : s.access] {
		text := strings.TrimSpace(line.Text)
		if !line.Active || text == "" || strings.HasPrefix(text, ";") {
			continue
		}
		command, _ := sourceCommand(text)
		switch command {
		case "IF", "SIF", "ELSEIF", "SELECTCASE", "BREAK", "CONTINUE", "RETURN":
			conditional = true
		}
	}
	if !conditional {
		return false
	}
	w, ok := s.rangeWitness(RangeWitness{Execution: &ExecutionWitness{Statement: s.source.lines[s.access].Text}})
	if !ok {
		return false
	}
	for _, line := range w.Body {
		if strings.HasPrefix(line, "$") || strings.Contains(line, "++") || strings.Contains(line, "--") {
			return false
		}
	}
	parts, ok := sourceForHeader(w.Header)
	if !ok {
		return false
	}
	arena := newExecutionArena(s.source.NamePolicy)
	counter, ok := parseExpressionIn(arena, parts[0])
	if !ok || counter.Kind() != syntax.Identifier {
		return false
	}
	name, ok := s.source.NamePolicy.Normalize(pkpolicy.NameVariables, counter.Symbol())
	if !ok || !w.localScalars[name] {
		return false
	}
	var bounds [3]int
	for i, part := range parts[1:] {
		expression, ok := parseExpressionIn(arena, part)
		if !ok {
			return false
		}
		value, state := syntax.EvaluateConstant(expression, nil, s.source.NamePolicy)
		if state != syntax.ConstantKnown || !value.Constant() {
			return false
		}
		bounds[i] = value.Min
	}
	first, end, step := bounds[0], bounds[1], bounds[2]
	low, high, ok := sourceForBounds(first, end, step)
	if !ok {
		return false
	}
	last := high
	if step < 0 {
		last = low
	}
	if _, ok := sourceCheckedAdd(last, step); !ok {
		return false
	}
	resolver := newForExecutionGateResolver(s.source)
	resolver.locals = w.localScalars
	resolver.firstIteration = first
	resolver.domain = []Interval{{low, high}}
	resolver.allowUnreachableStatements = true
	context, ok := forExecutionStatementContext(arena, w.Body, w.Execution.BodyLines, w.Execution.BodyIndex, name, low, high, step, resolver)
	if !ok {
		return false
	}
	for _, exit := range context.exits {
		for _, guard := range exit.guards {
			if !forExecutionConditionCertain(guard.expression, name, resolver) {
				return false
			}
		}
	}
	allowed := context.allowed
	for _, guard := range context.guards {
		values, ok := forGuardIntervalsWithResolver(guard.expression, name, guard.truth, resolver)
		if !ok {
			return false
		}
		allowed = IntersectIntervals(allowed, values)
	}
	_, reached := FirstValue(allowed, low, high, step)
	if !reached {
		s.cacheRepeatedUnreachable(key, name)
	}
	return !reached
}

func (s Scope) cacheRepeatedUnreachable(key repeatedLoopKey, counter string) {
	var guardValue int
	var guardSet bool
	var accesses []int
	phase := 0
	for i := s.span.header + 1; i < s.span.next; i++ {
		line := s.source.lines[i]
		if !line.Active {
			continue
		}
		text := strings.TrimSpace(line.Text)
		if text == "" || strings.HasPrefix(text, ";") {
			continue
		}
		if line.Ambiguous || line.ConditionalDepth != 0 {
			return
		}
		command, operand := sourceCommand(text)
		switch phase {
		case 0:
			if command != "IF" {
				return
			}
			arena := newExecutionArena(s.source.NamePolicy)
			guard, ok := parseExpressionIn(arena, operand)
			if !ok || guard.Kind() != syntax.Binary || guard.Symbol() != "==" {
				return
			}
			left, right := guard.Child(guard.Node().Left), guard.Child(guard.Node().Right)
			if left.Kind() == syntax.Integer && right.Kind() == syntax.Identifier {
				left, right = right, left
			}
			if left.Kind() != syntax.Identifier || !s.source.NamePolicy.Equal(pkpolicy.NameVariables, left.Symbol(), counter) || right.Kind() != syntax.Integer || guardSet && guardValue != right.Value() {
				return
			}
			guardValue, guardSet = right.Value(), true
			phase = 1
		case 1:
			if command == "" || command == "IF" || command == "SIF" || command == "ELSE" || command == "ELSEIF" || command == "ENDIF" || command == "BREAK" || command == "CONTINUE" || command == "RETURN" {
				return
			}
			accesses = append(accesses, i)
			phase = 2
		case 2:
			if command != "ENDIF" || strings.TrimSpace(operand) != "" {
				return
			}
			phase = 0
		}
	}
	if phase != 0 || len(accesses) < 2 {
		return
	}
	index := make(map[int]bool, len(accesses))
	for _, access := range accesses {
		index[access] = true
	}
	if !index[s.access] {
		return
	}
	s.source.mu.Lock()
	if s.source.repeatedUnreachable == nil {
		s.source.repeatedUnreachable = make(map[repeatedLoopKey]map[int]bool)
	}
	s.source.repeatedUnreachable[key] = index
	s.source.mu.Unlock()
}

func (s Scope) ExecutedIndexBounds(index expr.ExprCertificate, claim RangeWitness) (int, int, bool) {
	w, ok := s.rangeWitness(claim)
	if !ok || w.Execution == nil || !certifiesArrayDeclarationWithPolicy(w.Array, index.NamePolicy) {
		return 0, 0, false
	}
	parts, ok := sourceForHeader(w.Header)
	if !ok || !sourceForCounterHeaderWithPolicy(parts[0], w.Counter, index.NamePolicy) || !sourceNext(w.Next) ||
		!expr.VerifySourceExpression(parts[1], w.Start) || !expr.VerifySourceExpression(parts[2], w.End) ||
		!expr.VerifySourceExpression(parts[3], w.Step) || !expr.VerifySourceExpression(w.IndexSource, index) {
		return 0, 0, false
	}
	start, startOK := expr.Verify(w.Start)
	end, endOK := expr.Verify(w.End)
	stepValue, stepOK := expr.Verify(w.Step)
	if !startOK || !endOK || !stepOK || !start.Constant() || !end.Constant() || !stepValue.Constant() {
		return 0, 0, false
	}
	low, high, ok := sourceForBounds(int(start.Min), int(end.Min), int(stepValue.Min))
	if !ok {
		return 0, 0, false
	}
	resolver := newForExecutionGateResolver(s.source)
	resolver.locals = w.localScalars
	if step := int(stepValue.Min); step < 0 {
		resolver.firstIteration = high
	} else {
		resolver.firstIteration = low
	}
	resolver.monotoneFlags = sourceMonotoneForFlags(s.source, w)
	scale, offset, ok := counterTerms(index, w.Counter)
	if !ok {
		return 0, 0, false
	}
	value, ok := expr.Verify(index)
	if !ok || !value.Known() {
		return 0, 0, false
	}
	min, max, ok := affineCounterBounds(low, high, scale, offset)
	if !ok || value.Min > min || value.Max < max {
		return 0, 0, false
	}
	return forExecutionBounds(index, w, low, high, int(stepValue.Min), scale, offset, s.source, resolver)
}

type forGuard struct {
	expression syntax.Ref
	truth      bool
}

func certifyForExecution(index expr.ExprCertificate, w RangeWitness, low, high, step, scale, offset int, source *Source) bool {
	x := w.Execution
	if x == nil || x.BodyIndex < 0 || x.BodyIndex >= len(w.Body) || x.AccessOrdinal < 0 ||
		w.Body[x.BodyIndex] != x.Statement || step == 0 {
		return false
	}
	resolver := newForExecutionGateResolver(source)
	resolver.locals = w.localScalars
	resolver.firstIteration = low
	if step < 0 {
		resolver.firstIteration = high
	}
	resolver.monotoneFlags = sourceMonotoneForFlags(source, w)
	min, max, ok := forExecutionBounds(index, w, low, high, step, scale, offset, source, resolver)
	return ok && min == x.Min && max == x.Max && (min < 0 || max >= w.Array.Size)
}

func forExecutionBounds(index expr.ExprCertificate, w RangeWitness, low, high, step, scale, offset int, source *Source, resolver *forExecutionGateResolver) (int, int, bool) {
	x := w.Execution
	if x == nil || x.BodyIndex < 0 || x.BodyIndex >= len(w.Body) || x.AccessOrdinal < 0 ||
		w.Body[x.BodyIndex] != x.Statement || step == 0 {
		return 0, 0, false
	}
	last := high
	if step < 0 {
		last = low
	}
	if _, ok := sourceCheckedAdd(last, step); !ok {
		return 0, 0, false
	}
	policy := pkpolicy.DefaultNamePolicy()
	if source != nil {
		policy = source.NamePolicy
	}
	arena := newExecutionArena(policy)
	if resolver == nil {
		resolver = newForExecutionGateResolver(source)
	}
	if resolver.locals == nil {
		resolver.locals = w.localScalars
	}
	if resolver.arrayEvidence == nil {
		resolver.arrayEvidence = sourceForExecutionArrays(source)
	}
	if resolver.domain == nil {
		resolver.domain = []Interval{{low, high}}
	}
	if resolver.monotoneFlags == nil {
		resolver.monotoneFlags = sourceMonotoneForFlags(source, w)
	}
	context, valid := forExecutionStatementContext(arena, w.Body, x.BodyLines, x.BodyIndex, w.Counter, low, high, step, resolver)
	if !valid {
		return 0, 0, false
	}
	roots, ok := forExecutionRootsWithResolver(arena, x.Statement, w.Array.Name, w.Counter, w.localScalars, resolver)
	if !ok {
		return 0, 0, false
	}
	ordinal := 0
	var target syntax.Ref
	var guards []forGuard
	var prerequisites []syntax.Ref
	targetRoot := -1
	var visit func(syntax.Ref, []forGuard, []syntax.Ref)
	visit = func(expr syntax.Ref, path []forGuard, prefix []syntax.Ref) {
		n := expr.Node()
		if n.Kind == syntax.Array && policy.Equal(pkpolicy.NameVariables, expr.Symbol(), w.Array.Name) {
			if ordinal == x.AccessOrdinal {
				target, guards = expr, append([]forGuard(nil), path...)
				prerequisites = append([]syntax.Ref(nil), prefix...)
			}
			ordinal++
		}
		switch n.Kind {
		case syntax.Conditional:
			condition := expr.Child(n.Left)
			visit(condition, path, prefix)
			prefix = append(append([]syntax.Ref(nil), prefix...), condition)
			visit(expr.Child(n.Right), appendGuard(path, condition, true), prefix)
			visit(expr.Child(n.Third), appendGuard(path, condition, false), prefix)
		case syntax.Binary:
			if op := expr.Symbol(); contracts.BinaryFor(op).DivisorFirst {
				visit(expr.Child(n.Right), path, prefix)
				visit(expr.Child(n.Left), path, prefix)
				break
			}
			visit(expr.Child(n.Left), path, prefix)
			if op := expr.Symbol(); contracts.BinaryFor(op).Lazy {
				path = appendGuard(path, expr.Child(n.Left), !contracts.BinaryFor(op).SkipOnTrue)
			}
			visit(expr.Child(n.Right), path, append(append([]syntax.Ref(nil), prefix...), expr.Child(n.Left)))
		case syntax.Unary:
			visit(expr.Child(n.Left), path, prefix)
		case syntax.Array:
			for i := range int(n.Count) {
				visit(expr.Arg(i), path, prefix)
			}
		}
	}
	for i, root := range roots {
		before := target.Valid()
		visit(root, context.guards, nil)
		if !before && target.Valid() {
			targetRoot = i
		}
	}
	if !target.Valid() || target.Node().Count != 1 ||
		!expr.MatchSourceExpressionRef(target.Arg(0), index, index.Root) {
		return 0, 0, false
	}
	for _, guard := range append(append([]forGuard(nil), context.guards...), guards...) {
		if !forExecutionConditionCertain(guard.expression, w.Counter, resolver) {
			return 0, 0, false
		}
	}
	domain := []Interval{{low, high}}
	for _, guard := range context.guards {
		allowed, valid := forGuardIntervalsWithResolver(guard.expression, w.Counter, guard.truth, resolver)
		if !valid {
			return 0, 0, false
		}
		domain = IntersectIntervals(domain, allowed)
	}
	domain = IntersectIntervals(domain, context.allowed)
	values := []Interval{{low, high}}
	for _, guard := range guards {
		allowed, valid := forGuardIntervalsWithResolver(guard.expression, w.Counter, guard.truth, resolver)
		if !valid {
			return 0, 0, false
		}
		values = IntersectIntervals(values, allowed)
	}
	values = IntersectIntervals(values, context.allowed)
	var failure int
	fails := false
	stride := unsignedMagnitude(step)
	found, min, max := false, 0, 0
	for _, interval := range values {
		start, end, exists := ProgressionSlice(low, stride, interval.Lo, interval.Hi)
		if !exists {
			continue
		}
		lo, hi, ok := affineCounterBounds(start, end, scale, offset)
		if !ok {
			return 0, 0, false
		}
		if lo < 0 || hi >= w.Array.Size {
			if step < 0 {
				start = end
			}
			first := firstInvalidCounter(start, step, scale, offset, w.Array.Size)
			if !fails || step > 0 && first < failure || step < 0 && first > failure {
				failure, fails = first, true
			}
		}
		if !found || lo < min {
			min = lo
		}
		if !found || hi > max {
			max = hi
		}
		found = true
	}
	if !found {
		return 0, 0, false
	}
	// Earlier operands must complete through the first bad access.
	// Later operands need only complete on preceding iterations.
	if fails {
		through := Interval{low, failure}
		if step < 0 {
			through = Interval{failure, high}
		}
		domain = IntersectIntervals(domain, []Interval{through})
	}
	for i := 0; i < targetRoot; i++ {
		if !forExecutionRestTotalWithDomain(roots[i], syntax.Ref{}, w.Counter, w.Array, domain, resolver) {
			return 0, 0, false
		}
	}
	for _, prefix := range prerequisites {
		if !forExecutionRestTotalWithDomain(prefix, syntax.Ref{}, w.Counter, w.Array, domain, resolver) {
			return 0, 0, false
		}
	}

	if fails && (step > 0 && failure != low || step < 0 && failure != high) {
		prior := Interval{low, failure - step}
		if step < 0 {
			prior = Interval{failure - step, high}
		}
		domain = IntersectIntervals(domain, []Interval{prior})
		for _, root := range roots {
			if !forExecutionRestTotalWithDomain(root, target, w.Counter, w.Array, domain, resolver) {
				return 0, 0, false
			}
		}
	}
	return min, max, true
}

// The checked affine span has a failing endpoint. Starting inside the array,
// the index can cross only one edge, even for a descending loop.
func firstInvalidCounter(first, step, scale, offset, size int) int {
	index := first*scale + offset
	if index < 0 || index >= size {
		return first
	}
	remaining := index
	if (step > 0) == (scale > 0) {
		remaining = size - 1 - index
	}
	steps := uint64(remaining)/unsignedMagnitude(scale)/unsignedMagnitude(step) + 1
	return first + int(steps)*step
}

func forExecutionBodyTotal(source, counter string, resolver *forExecutionGateResolver) bool {
	if sourceIsAssignment(source) {
		return forExecutionAssignmentTotal(source, counter, resolver)
	}
	command, operand := sourceCommand(strings.TrimSpace(source))
	switch command {
	case "", "PRINT", "PRINTL":
		return true
	case "ELSE", "ENDIF":
		return strings.TrimSpace(operand) == ""
	case "IF", "ELSEIF":
		return withExpression(operand, func(expr syntax.Ref) bool {
			return forExecutionConditionWithResolver(expr, counter, resolver) ||
				forExecutionExpressionNoEffects(expr, counter, resolver)
		})
	case "SIF":
		return withExpression(operand, func(expr syntax.Ref) bool {
			return forExecutionConditionWithResolver(expr, counter, resolver) ||
				forExecutionExpressionNoEffects(expr, counter, resolver)
		})
	case "PRINTS", "PRINTSL", "PRINTV":
		return withExpression(operand, func(expr syntax.Ref) bool { return forExecutionPrefixTotalWithResolver(expr, counter, resolver) })
	}
	return false
}

func forExecutionAssignmentTotal(source, counter string, resolver *forExecutionGateResolver) bool {
	left, right, operator, ok := sourceAssignmentParts(source)
	if !ok || operator != "=" && operator != "'=" {
		return false
	}
	policy := pkpolicy.DefaultNamePolicy()
	if resolver != nil && resolver.source != nil {
		policy = resolver.source.NamePolicy
	}
	arena := newExecutionArena(policy)
	target, parsed := parseExpressionIn(arena, strings.TrimSpace(left))
	if !parsed {
		return false
	}
	if target.Node().Kind == syntax.Identifier {
		return forExecutionScalarAssignmentTotal(source, counter, resolver)
	}
	if target.Node().Kind != syntax.Array || policy.Equal(pkpolicy.NameVariables, target.Symbol(), counter) || sourceWritesCounter(source, counter, policy) {
		return false
	}
	value, parsed := parseExpressionIn(arena, strings.TrimSpace(right))
	return parsed && forExecutionExpressionNoEffects(target, counter, resolver) &&
		forExecutionExpressionNoEffects(value, counter, resolver)
}

func forExecutionScalarAssignmentTotal(source, counter string, resolver *forExecutionGateResolver) bool {
	left, right, operator, ok := sourceAssignmentParts(source)
	if !ok {
		return false
	}
	policy := pkpolicy.DefaultNamePolicy()
	if resolver != nil && resolver.source != nil {
		policy = resolver.source.NamePolicy
	}
	arena := newExecutionArena(policy)
	target, parsed := parseExpressionIn(arena, strings.TrimSpace(left))
	if !parsed || target.Node().Kind != syntax.Identifier {
		return false
	}
	name, nameOK := policy.Normalize(pkpolicy.NameVariables, target.Symbol())
	counterName, counterOK := policy.Normalize(pkpolicy.NameVariables, counter)
	if !nameOK || !counterOK || name == counterName || resolver == nil || !resolver.locals[name] {
		return false
	}
	if operator == "++" || operator == "--" {
		return strings.TrimSpace(right) == ""
	}
	if operator != "=" && operator != "'=" {
		return false
	}
	value, parsed := parseExpressionIn(arena, strings.TrimSpace(right))
	return parsed && forExecutionPureExpression(value, counter, resolver)
}

func forExecutionPureExpression(expression syntax.Ref, counter string, resolver *forExecutionGateResolver) bool {
	if !expression.Valid() {
		return false
	}
	node := expression.Node()
	switch node.Kind {
	case syntax.Integer, syntax.String:
		return true
	case syntax.Identifier:
		policy := pkpolicy.DefaultNamePolicy()
		if resolver != nil && resolver.source != nil {
			policy = resolver.source.NamePolicy
		}
		_, ok := policy.Normalize(pkpolicy.NameVariables, expression.Symbol())
		return ok
	case syntax.Unary:
		return forExecutionPureExpression(expression.Child(node.Left), counter, resolver)
	case syntax.Binary:
		if expression.Symbol() == "/" || expression.Symbol() == "%" {
			return false
		}
		return forExecutionPureExpression(expression.Child(node.Left), counter, resolver) &&
			forExecutionPureExpression(expression.Child(node.Right), counter, resolver)
	case syntax.Conditional:
		return forExecutionPureExpression(expression.Child(node.Left), counter, resolver) &&
			forExecutionPureExpression(expression.Child(node.Right), counter, resolver) &&
			forExecutionPureExpression(expression.Child(node.Third), counter, resolver)
	case syntax.Array:
		return forExecutionExpressionNoEffects(expression, counter, resolver)
	case syntax.Call:
		calls := guardedSafeCalls(resolver, nil)
		if calls == nil || !calls.allows(expression.Symbol(), int(node.Count), resolver) {
			return false
		}
		for index := range int(node.Count) {
			if !forExecutionPureExpression(expression.Arg(index), counter, resolver) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func forExecutionExpressionNoEffects(expression syntax.Ref, counter string, resolver *forExecutionGateResolver) bool {
	if !expression.Valid() {
		return false
	}
	node := expression.Node()
	switch node.Kind {
	case syntax.Integer, syntax.String:
		return true
	case syntax.Identifier:
		policy := pkpolicy.DefaultNamePolicy()
		if resolver != nil && resolver.source != nil {
			policy = resolver.source.NamePolicy
		}
		_, ok := policy.Normalize(pkpolicy.NameVariables, expression.Symbol())
		return ok
	case syntax.Unary:
		return forExecutionExpressionNoEffects(expression.Child(node.Left), counter, resolver)
	case syntax.Binary:
		if expression.Symbol() == "/" || expression.Symbol() == "%" {
			return false
		}
		return forExecutionExpressionNoEffects(expression.Child(node.Left), counter, resolver) &&
			forExecutionExpressionNoEffects(expression.Child(node.Right), counter, resolver)
	case syntax.Conditional:
		return forExecutionExpressionNoEffects(expression.Child(node.Left), counter, resolver) &&
			forExecutionExpressionNoEffects(expression.Child(node.Right), counter, resolver) &&
			forExecutionExpressionNoEffects(expression.Child(node.Third), counter, resolver)
	case syntax.Array:
		if resolver == nil || resolver.arrayEvidence == nil || resolver.domain == nil {
			return false
		}
		policy := pkpolicy.DefaultNamePolicy()
		if resolver.source != nil {
			policy = resolver.source.NamePolicy
		}
		arrayName, nameOK := policy.Normalize(pkpolicy.NameVariables, expression.Symbol())
		array, ok := resolver.arrayEvidence[arrayName]
		if !nameOK || !ok {
			return false
		}
		return forExecutionTotal(expression, syntax.Ref{}, counter, array, resolver.domain, resolver)
	case syntax.Call:
		calls := guardedSafeCalls(resolver, nil)
		if calls == nil || !calls.allows(expression.Symbol(), int(node.Count), resolver) {
			return false
		}
		for index := range int(node.Count) {
			if !forExecutionExpressionNoEffects(expression.Arg(index), counter, resolver) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func sourceMonotoneForFlags(source *Source, witness RangeWitness) map[string]bool {
	if source == nil || witness.Execution == nil || len(witness.localScalars) == 0 {
		return nil
	}
	header, function, bodyLines, ok := sourceForExecutionLoopSpan(source, witness)
	if !ok || witness.Execution.BodyIndex < 0 || witness.Execution.BodyIndex >= len(bodyLines) {
		return nil
	}
	type flagState struct {
		initialized bool
		writes      int
		invalid     bool
	}
	states := map[string]flagState{}
	preheaderUnsafe := false
	for index := function + 1; index < header; index++ {
		line := source.lines[index]
		if !line.Active {
			continue
		}
		command, _ := sourceCommand(strings.TrimSpace(line.Text))
		if counterSpecificCallCommand(command) || command == "REF" || command == "REFBYNAME" || len(sourceCallNames(line.Text)) != 0 {
			preheaderUnsafe = true
		}
		left, right, operator, assigned := sourceAssignmentParts(strings.TrimSpace(line.Text))
		if !assigned {
			continue
		}
		name, ok := sourceExecutionIdentifier(left, source.NamePolicy)
		if !ok || !witness.localScalars[name] {
			continue
		}
		state := states[name]
		if state.initialized {
			state.invalid = true
		} else if operator != "=" || !sourceExecutionConstant(right, 0, source.NamePolicy) {
			state.invalid = true
		} else {
			state.initialized = true
		}
		states[name] = state
	}
	if preheaderUnsafe {
		for name, state := range states {
			state.invalid = true
			states[name] = state
		}
	}
	for bodyIndex, lineIndex := range bodyLines {
		line := strings.TrimSpace(source.lines[lineIndex].Text)
		left, right, operator, assigned := sourceAssignmentParts(line)
		if !assigned {
			continue
		}
		name, ok := sourceExecutionIdentifier(left, source.NamePolicy)
		if !ok || !witness.localScalars[name] {
			continue
		}
		state := states[name]
		if !state.initialized || bodyIndex <= witness.Execution.BodyIndex || operator != "=" || !sourceExecutionConstant(right, 1, source.NamePolicy) {
			state.invalid = true
			states[name] = state
			continue
		}
		state.writes++
		states[name] = state
	}
	flags := map[string]bool{}
	for name, state := range states {
		if state.initialized && state.writes > 0 && !state.invalid {
			flags[name] = true
		}
	}
	return flags
}

func sourceForExecutionLoopSpan(source *Source, witness RangeWitness) (int, int, []int, bool) {
	if source == nil || len(witness.Body) == 0 {
		return 0, 0, nil, false
	}
	matches := 0
	var foundHeader, foundFunction int
	var foundBody []int
	for header := range source.lines {
		line := source.lines[header]
		if !line.Active || strings.TrimSpace(line.Text) != strings.TrimSpace(witness.Header) {
			continue
		}
		function := header
		for function > 0 && !(source.lines[function].Active && strings.HasPrefix(strings.TrimSpace(source.lines[function].Text), "@")) {
			function--
		}
		body := make([]int, 0, len(witness.Body))
		bodyIndex := 0
		next := -1
		for index := header + 1; index < len(source.lines); index++ {
			current := source.lines[index]
			if !current.Active {
				continue
			}
			text := strings.TrimSpace(current.Text)
			if bodyIndex < len(witness.Body) && text == strings.TrimSpace(witness.Body[bodyIndex]) {
				body = append(body, index)
				bodyIndex++
				continue
			}
			if bodyIndex == len(witness.Body) && text == strings.TrimSpace(witness.Next) {
				next = index
			}
			break
		}
		if bodyIndex != len(witness.Body) || next < 0 {
			continue
		}
		matches++
		foundHeader, foundFunction, foundBody = header, function, body
	}
	return foundHeader, foundFunction, foundBody, matches == 1
}

func sourceExecutionIdentifier(source string, policies ...pkpolicy.NamePolicy) (string, bool) {
	policy := pkpolicy.DefaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	arena := newExecutionArena(policy)
	expression, ok := parseExpressionIn(arena, strings.TrimSpace(source))
	if !ok || !expression.Valid() || expression.Node().Kind != syntax.Identifier {
		return "", false
	}
	return policy.Normalize(pkpolicy.NameVariables, expression.Symbol())
}

func sourceExecutionConstant(source string, wanted int, policies ...pkpolicy.NamePolicy) bool {
	policy := pkpolicy.DefaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	arena := newExecutionArena(policy)
	expression, ok := parseExpressionIn(arena, strings.TrimSpace(source))
	if !ok {
		return false
	}
	value, ok := evalSourceConstant(expression)
	return ok && value.Constant() && value.Kind == pkvalue.IntegerValue && value.Min == wanted
}

type forExecutionBranch struct {
	selector   string
	conditions []syntax.Ref
	current    syntax.Ref
	hasCurrent bool
	elseSeen   bool
}

type forExecutionExit struct {
	guards []forGuard
	line   int
	kind   string
}

type forExecutionContext struct {
	guards  []forGuard
	allowed []Interval
	exits   []forExecutionExit
}

func forExecutionStatementContext(arena *syntax.Arena, body []string, lines []ExecutionPhysicalLine, target int, counter string, low, high, step int, resolver *forExecutionGateResolver) (forExecutionContext, bool) {
	if arena == nil || target < 0 || target >= len(body) {
		return forExecutionContext{}, false
	}
	var stack []forExecutionBranch
	var guards []forGuard
	var exits []forExecutionExit
	var pendingSIF syntax.Ref
	pendingSIFLine := -2
	for i, source := range body {
		command, operand := sourceCommand(strings.TrimSpace(source))
		if len(stack) > 0 && stack[len(stack)-1].selector != "" && !stack[len(stack)-1].hasCurrent && !stack[len(stack)-1].elseSeen && command != "CASE" {
			return forExecutionContext{}, false
		}
		if i == target && (command == "SELECTCASE" || command == "CASE" || command == "CASEELSE" || command == "ENDSELECT") {
			return forExecutionContext{}, false
		}
		if i == target {
			if pendingSIF.Valid() {
				if pendingSIFLine != i-1 || !forExecutionPhysicallyAdjacent(lines, pendingSIFLine, i) {
					return forExecutionContext{}, false
				}
				guards = append(guards, forGuard{expression: pendingSIF, truth: true})
				pendingSIF = syntax.Ref{}
				pendingSIFLine = -2
			}
			for _, branch := range stack {
				for _, condition := range branch.conditions {
					guards = append(guards, forGuard{expression: condition, truth: false})
				}
				if branch.hasCurrent {
					guards = append(guards, forGuard{expression: branch.current, truth: true})
				}
			}
			if command == "IF" {
				condition, ok := parseExpressionIn(arena, operand)
				if !ok {
					return forExecutionContext{}, false
				}
				stack = append(stack, forExecutionBranch{current: condition, hasCurrent: true})
			} else if command == "ELSEIF" {
				if len(stack) == 0 || stack[len(stack)-1].selector != "" || stack[len(stack)-1].elseSeen {
					return forExecutionContext{}, false
				}
				condition, ok := parseExpressionIn(arena, operand)
				if !ok {
					return forExecutionContext{}, false
				}
				branch := &stack[len(stack)-1]
				if branch.hasCurrent {
					branch.conditions = append(branch.conditions, branch.current)
				}
				branch.current, branch.hasCurrent = condition, true
			}
			continue
		}
		switch command {
		case "SELECTCASE":
			if pendingSIF.Valid() || resolver == nil || resolver.source == nil {
				return forExecutionContext{}, false
			}
			selector, parsed := parseExpressionIn(arena, operand)
			name, named := forExecutionNameKey(resolver, pkpolicy.NameVariables, strings.TrimSpace(operand))
			counterName, counterOK := forExecutionNameKey(resolver, pkpolicy.NameVariables, counter)
			if !parsed || selector.Kind() != syntax.Identifier || !named || !counterOK || name != counterName || !resolver.locals[name] {
				return forExecutionContext{}, false
			}
			stack = append(stack, forExecutionBranch{selector: strings.TrimSpace(operand)})
			continue
		case "CASE":
			if pendingSIF.Valid() || len(stack) == 0 || stack[len(stack)-1].selector == "" || stack[len(stack)-1].elseSeen {
				return forExecutionContext{}, false
			}
			branch := &stack[len(stack)-1]
			text, valid := forSelectionCondition(branch.selector, operand)
			condition, parsed := parseExpressionIn(arena, text)
			if !valid || !parsed || !forExecutionConditionWithResolver(condition, counter, resolver) {
				return forExecutionContext{}, false
			}
			if branch.hasCurrent {
				branch.conditions = append(branch.conditions, branch.current)
			}
			branch.current, branch.hasCurrent = condition, true
			continue
		case "SIF":
			condition, ok := parseExpressionIn(arena, operand)
			if !ok || !forExecutionConditionWithResolver(condition, counter, resolver) || pendingSIF.Valid() {
				return forExecutionContext{}, false
			}
			pendingSIF, pendingSIFLine = condition, i
			continue
		case "IF":
			condition, ok := parseExpressionIn(arena, operand)
			if !ok || !forExecutionConditionWithResolver(condition, counter, resolver) {
				return forExecutionContext{}, false
			}
			stack = append(stack, forExecutionBranch{current: condition, hasCurrent: true})
		case "ELSEIF":
			if len(stack) == 0 || stack[len(stack)-1].selector != "" || stack[len(stack)-1].elseSeen {
				return forExecutionContext{}, false
			}
			condition, ok := parseExpressionIn(arena, operand)
			if !ok || !forExecutionConditionWithResolver(condition, counter, resolver) {
				return forExecutionContext{}, false
			}
			branch := &stack[len(stack)-1]
			if branch.hasCurrent {
				branch.conditions = append(branch.conditions, branch.current)
			}
			branch.current, branch.hasCurrent = condition, true
		case "ELSE", "CASEELSE":
			if len(stack) == 0 || stack[len(stack)-1].elseSeen || strings.TrimSpace(operand) != "" {
				return forExecutionContext{}, false
			}
			branch := &stack[len(stack)-1]
			if (branch.selector != "") != (command == "CASEELSE") || command == "CASEELSE" && (pendingSIF.Valid() || !branch.hasCurrent) {
				return forExecutionContext{}, false
			}
			if branch.hasCurrent {
				branch.conditions = append(branch.conditions, branch.current)
			}
			branch.current, branch.hasCurrent, branch.elseSeen = syntax.Ref{}, false, true
			if command == "CASEELSE" {
				continue
			}
		case "ENDIF", "ENDSELECT":
			if len(stack) == 0 || (stack[len(stack)-1].selector != "") != (command == "ENDSELECT") || strings.TrimSpace(operand) != "" {
				return forExecutionContext{}, false
			}
			branch := stack[len(stack)-1]
			if command == "ENDSELECT" && (pendingSIF.Valid() || !branch.hasCurrent && !branch.elseSeen) {
				return forExecutionContext{}, false
			}
			stack = stack[:len(stack)-1]
			if command == "ENDSELECT" {
				continue
			}
		case "BREAK", "CONTINUE", "RETURN":
			if strings.TrimSpace(operand) != "" {
				return forExecutionContext{}, false
			}
			path := currentForExecutionGuards(stack)
			if pendingSIF.Valid() {
				if pendingSIFLine != i-1 || !forExecutionPhysicallyAdjacent(lines, pendingSIFLine, i) {
					return forExecutionContext{}, false
				}
				path = append(path, forGuard{expression: pendingSIF, truth: true})
			}
			exits = append(exits, forExecutionExit{guards: path, line: i, kind: command})
			pendingSIF = syntax.Ref{}
			pendingSIFLine = -2
			continue
		case "GOTO", "JUMP", "CALL", "CALLFORM", "RETURNF", "FOR", "NEXT", "WHILE", "WEND", "DO", "LOOP", "REPEAT", "REND", "TRY", "CATCH", "ENDCATCH":
			return forExecutionContext{}, false
		}
		if pendingSIF.Valid() {
			return forExecutionContext{}, false
		}
		if !forExecutionBodyTotal(source, counter, resolver) {
			if resolver == nil || !resolver.allowUnreachableStatements {
				return forExecutionContext{}, false
			}
			path := currentForExecutionGuards(stack)
			certain := len(path) > 0
			for _, guard := range path {
				if !forExecutionConditionCertain(guard.expression, counter, resolver) {
					certain = false
					break
				}
			}
			if certain {
				values, known := forExecutionPathIntervals(path, counter, resolver)
				if known {
					if _, reachable := FirstValue(values, low, high, step); !reachable {
						continue
					}
				}
			}
			if resolver.arrayEvidence == nil {
				resolver.arrayEvidence = sourceForExecutionArrays(resolver.source)
				if forExecutionBodyTotal(source, counter, resolver) {
					continue
				}
			}
			return forExecutionContext{}, false
		}
	}
	if len(stack) != 0 || pendingSIF.Valid() {
		return forExecutionContext{}, false
	}
	allowed := []Interval{{math.MinInt, math.MaxInt}}
	var continued []Interval
	for _, exit := range exits {
		exitValues, ok := forExecutionPathIntervals(exit.guards, counter, resolver)
		if !ok {
			return forExecutionContext{}, false
		}
		exitValues = SubtractIntervals(exitValues, continued)
		if exit.kind == "CONTINUE" {
			continued = NormalizeIntervals(append(continued, exitValues...))
			if exit.line < target {
				allowed = SubtractIntervals(allowed, exitValues)
			}
			continue
		}
		first, found := FirstValue(exitValues, low, high, step)
		if !found {
			continue
		}
		if exit.line < target {
			if step > 0 {
				end, ok := sourceCheckedSub(first, 1)
				if !ok {
					allowed = nil
				} else {
					allowed = IntersectIntervals(allowed, []Interval{{low, end}})
				}
			} else {
				start, ok := sourceCheckedAdd(first, 1)
				if !ok {
					allowed = nil
				} else {
					allowed = IntersectIntervals(allowed, []Interval{{start, high}})
				}
			}
		} else if step > 0 {
			allowed = IntersectIntervals(allowed, []Interval{{low, first}})
		} else {
			allowed = IntersectIntervals(allowed, []Interval{{first, high}})
		}
	}
	return forExecutionContext{guards: guards, allowed: allowed, exits: exits}, true
}

func forExecutionPhysicallyAdjacent(lines []ExecutionPhysicalLine, before, after int) bool {
	if before < 0 || after < 0 || before >= len(lines) || after >= len(lines) || lines[before].End == 0 || lines[after].Start == 0 || lines[before].End == ^uint32(0) {
		return false
	}
	return lines[before].End+1 == lines[after].Start
}

func currentForExecutionGuards(stack []forExecutionBranch) []forGuard {
	var guards []forGuard
	for _, branch := range stack {
		for _, condition := range branch.conditions {
			guards = append(guards, forGuard{expression: condition, truth: false})
		}
		if branch.hasCurrent {
			guards = append(guards, forGuard{expression: branch.current, truth: true})
		}
	}
	return guards
}

func forExecutionPathIntervals(guards []forGuard, counter string, resolver *forExecutionGateResolver) ([]Interval, bool) {
	values := []Interval{{math.MinInt, math.MaxInt}}
	for _, guard := range guards {
		allowed, ok := forGuardIntervalsWithResolver(guard.expression, counter, guard.truth, resolver)
		if !ok {
			return nil, false
		}
		values = IntersectIntervals(values, allowed)
	}
	return values, true
}

func forExecutionPrefixTotalWithResolver(expr syntax.Ref, counter string, resolver *forExecutionGateResolver, arrays ...source.ArrayDeclarationWitness) bool {
	var array source.ArrayDeclarationWitness
	if len(arrays) == 1 {
		array = arrays[0]
	} else if len(arrays) > 1 {
		return false
	}
	return forExecutionRestTotalWithDomain(expr, syntax.Ref{}, counter, array, []Interval{{math.MinInt, math.MaxInt}}, resolver)
}

func appendGuard(path []forGuard, expression syntax.Ref, truth bool) []forGuard {
	result := make([]forGuard, len(path)+1)
	copy(result, path)
	result[len(path)] = forGuard{expression, truth}
	return result
}

func forExecutionRoots(arena *syntax.Arena, source, array, counter string, locals ...map[string]bool) ([]syntax.Ref, bool) {
	var allowed map[string]bool
	if len(locals) != 0 {
		allowed = locals[0]
	}
	return forExecutionRootsWithResolver(arena, source, array, counter, allowed, nil)
}

func forExecutionRootsWithResolver(arena *syntax.Arena, source, array, counter string, locals map[string]bool, resolver *forExecutionGateResolver) ([]syntax.Ref, bool) {
	var parts []string
	if sourceIsAssignment(source) {
		left, right, op, ok := sourceAssignmentParts(source)
		if !ok || op != "=" && op != "'=" || sourceWritesCounter(source, counter) {
			return nil, false
		}
		target, ok := parseExpressionIn(arena, left)
		if !ok || !sourceEagerRangeExpression(target) {
			return nil, false
		}
		switch target.Node().Kind {
		case syntax.Array:
			arrayName, arrayOK := forExecutionNameKey(resolver, pkpolicy.NameVariables, target.Symbol())
			wantedName, wantedOK := forExecutionNameKey(resolver, pkpolicy.NameVariables, array)
			if !arrayOK || !wantedOK || arrayName != wantedName {
				return nil, false
			}
			parts = []string{left, right}
		case syntax.Identifier:
			name, nameOK := forExecutionNameKey(resolver, pkpolicy.NameVariables, target.Symbol())
			counterName, counterOK := forExecutionNameKey(resolver, pkpolicy.NameVariables, counter)
			if !nameOK || !counterOK || name == counterName || !locals[name] {
				return nil, false
			}
			parts = []string{right}
		default:
			return nil, false
		}
	} else {
		command, operands := sourceCommand(strings.TrimSpace(source))
		var output bool
		switch command {
		case "SIF":
			parts, output = []string{operands}, true
		case "IF", "ELSEIF":
			parts, output = []string{operands}, true
		case "PRINTS", "PRINTSL":
			parts, output = []string{operands}, true
		case "PRINTV":
			parts, output = splitSourceTopLevel(operands, ','), true
		}
		if !output {
			return nil, false
		}
	}
	roots := make([]syntax.Ref, 0, len(parts))
	for _, part := range parts {
		expr, ok := parseExpressionIn(arena, part)
		if !ok {
			return nil, false
		}
		roots = append(roots, expr)
	}
	return roots, true
}

func forGuardIntervals(expr syntax.Ref, counter string, truth bool) ([]Interval, bool) {
	return forGuardIntervalsWithResolver(expr, counter, truth, nil)
}

func forGuardIntervalsWithResolver(expr syntax.Ref, counter string, truth bool, resolver *forExecutionGateResolver) ([]Interval, bool) {
	domain := []Interval{{math.MinInt, math.MaxInt}}
	if resolver != nil && len(resolver.domain) != 0 {
		domain = resolver.domain
	}
	trueValues, falseValues, ok := forExecutionBooleanDomains(expr, counter, domain, resolver)
	if !ok {
		return nil, false
	}
	if truth {
		return trueValues, true
	}
	return falseValues, true
}

func counterTerms(index expr.ExprCertificate, counter string) (int, int, bool) {
	if offset, ok := expr.AffineCounterOffset(index, counter); ok {
		return 1, offset, true
	}
	return expr.AffineCounter(index, counter)
}

func affineCounterBounds(low, high, scale, offset int) (int, int, bool) {
	a, aok := pkvalue.CheckedMul(low, scale)
	b, bok := pkvalue.CheckedMul(high, scale)
	if !aok || !bok {
		return 0, 0, false
	}
	a, aok = sourceCheckedAdd(a, offset)
	b, bok = sourceCheckedAdd(b, offset)
	if !aok || !bok {
		return 0, 0, false
	}
	if a > b {
		a, b = b, a
	}
	return a, b, true
}
