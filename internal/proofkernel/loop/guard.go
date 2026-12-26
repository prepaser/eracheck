package loop

import (
	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
	"math"
	"strings"
)

type guardedSafeExpression struct {
	value  syntax.Ref
	guards []forGuard
}

type guardedSafeBranch struct {
	kind       string
	conditions []syntax.Ref
	current    syntax.Ref
	hasCurrent bool
	elseSeen   bool
	caseElse   bool
}

type guardedSafeCallIdentity struct {
	name  string
	arity int
}

type guardedSafeCallCache struct {
	source  *Source
	checked map[guardedSafeCallIdentity]bool
	allowed map[guardedSafeCallIdentity]bool
}

func (c *guardedSafeCallCache) allows(name string, arity int, resolver *forExecutionGateResolver) bool {
	if c == nil || c.source == nil {
		return false
	}
	normalized, ok := c.source.NamePolicy.Normalize(pkpolicy.NameFunctions, name)
	if !ok || normalized == "" {
		return false
	}
	id := guardedSafeCallIdentity{normalized, arity}
	if c.checked[id] {
		return c.allowed[id]
	}
	c.checked[id] = true
	count, complete := c.source.sourceFunctionNameCount(id.name)
	if !complete {
		return false
	}
	if count != 0 {
		if gate, ok := resolver.gate(id.name); ok && regionsCoverIntegerDomain(gate.regions) && arity == 1 {
			c.allowed[id] = true
			return true
		}
		c.allowed[id] = c.source.certifiesReadOnlyFunction(id.name, arity)
		if !c.allowed[id] {
			depth := 0
			if resolver != nil {
				depth = resolver.pureFormDepth + 1
			}
			c.allowed[id] = c.source.certifiesPureFormFunctionDepth(id.name, arity, depth)
		}
		return c.allowed[id]
	}
	c.allowed[id] = guardedSafeMethodCall(id.name, arity)
	return c.allowed[id]
}

func guardedSafeCalls(resolver *forExecutionGateResolver, caches []*guardedSafeCallCache) *guardedSafeCallCache {
	if len(caches) > 0 && caches[0] != nil {
		return caches[0]
	}
	if resolver == nil || resolver.source == nil {
		return nil
	}
	return &guardedSafeCallCache{source: resolver.source, checked: map[guardedSafeCallIdentity]bool{}, allowed: map[guardedSafeCallIdentity]bool{}}
}

func (scope Scope) CertifiesGuardedSafeIndex(index expr.ExprCertificate, claim RangeWitness) bool {
	w, ok := scope.rangeWitness(claim)
	if !ok || w.Execution == nil || !certifiesArrayDeclarationWithPolicy(w.Array, scope.source.NamePolicy) || !guardedSafeCounterIsPrivate(w, w.Counter) {
		return false
	}
	parts, ok := syntax.ForHeader(w.Header, pkpolicy.DefaultSyntaxPolicy())
	if !ok || !sourceForCounterHeaderWithPolicy(parts[0], w.Counter, scope.source.NamePolicy) || !syntax.IsNext(w.Next, pkpolicy.DefaultSyntaxPolicy()) ||
		!expr.VerifySourceExpression(parts[1], w.Start) || !expr.VerifySourceExpression(parts[2], w.End) ||
		!expr.VerifySourceExpression(parts[3], w.Step) || !expr.VerifySourceExpression(w.IndexSource, index) {
		return false
	}
	offset, ok := expr.AffineCounterOffset(index, w.Counter)
	sourceOffset, sourceOffsetOK := sourceIndexCounterOffset(w.IndexSource, w.Counter)
	if !ok || !sourceOffsetOK || offset != sourceOffset {
		return false
	}
	if w.Array.Size <= 0 {
		return false
	}
	resolver := newForExecutionGateResolver(scope.source)
	calls := &guardedSafeCallCache{source: scope.source, checked: map[guardedSafeCallIdentity]bool{}, allowed: map[guardedSafeCallIdentity]bool{}}
	arena := newExecutionArena(scope.source.NamePolicy)
	roots, ok := guardedSafeRoots(arena, w.Execution.Statement)
	if !ok {
		return false
	}
	target, ok := guardedSafeFindAccess(roots, w.Array.Name, w.Execution.AccessOrdinal, scope.source.NamePolicy)
	if !ok || target.value.Node().Count != 1 ||
		!expr.MatchSourceExpressionRef(target.value.Arg(0), index, index.Root) {
		return false
	}
	if !guardedSafeExpressionsHaveNoUserEffects(roots, resolver, calls) {
		return false
	}
	domain := []Interval{{math.MinInt, math.MaxInt}}
	scopeGuards, ok := guardedSafeScopeGuards(arena, w)
	if !ok {
		return false
	}
	gateDomain := false
	for _, guard := range append(scopeGuards, target.guards...) {
		allowed, ok := guardedSafeGuardIntervals(guard.expression, w.Counter, guard.truth, domain, resolver, calls)
		if !ok {
			return false
		}
		next := IntersectIntervals(domain, allowed)
		if !guardedSafeSameIntervals(next, domain) && guardedSafeExpressionHasCatalogGate(guard.expression, w.Counter, resolver) {
			gateDomain = true
		}
		domain = next
	}
	if !gateDomain {
		return false
	}
	for _, interval := range domain {
		minimum, minOK := value.CheckedAdd(interval.Lo, offset)
		maximum, maxOK := value.CheckedAdd(interval.Hi, offset)
		if !minOK || !maxOK || minimum < 0 || maximum >= w.Array.Size {
			return false
		}
	}
	if len(domain) == 0 || !guardedSafeBlockStructure(w) || !guardedSafeFunctionHasNoCounterAlias(scope, w.Counter) ||
		!guardedSafeControlTransfers(scope, w, target.guards, resolver, calls) || !sourceBoundGuardedSafeLoop(scope) {
		return false
	}
	return true
}

func guardedSafeSameIntervals(left, right []Interval) bool {
	left = NormalizeIntervals(append([]Interval(nil), left...))
	right = NormalizeIntervals(append([]Interval(nil), right...))
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func guardedSafeRoots(arena *syntax.Arena, source string) ([]syntax.Ref, bool) {
	if arena == nil || strings.TrimSpace(source) == "" {
		return nil, false
	}
	var parts []string
	if left, right, _, assignment := syntax.StatementAssignmentParts(source, pkpolicy.DefaultSyntaxPolicy()); assignment {
		parts = []string{left, right}
	} else {
		command, operand := sourceCommand(strings.TrimSpace(source))
		switch command {
		case "IF", "ELSEIF", "SIF", "SELECTCASE":
			parts = []string{operand}
		case "CASE":
			var ok bool
			parts, ok = guardedSafeCaseExpressions(operand)
			if !ok {
				return nil, false
			}
		case "ELSE", "ENDIF", "CASEELSE", "ENDSELECT":
			if strings.TrimSpace(operand) != "" {
				return nil, false
			}
			return nil, true
		case "RETURN", "RETURNF", "BREAK", "CONTINUE":
			return nil, false
		default:
			contract, ok := guardedSafeCommandContract(command, operand)
			if !ok {
				return nil, false
			}
			if runtimePlainPrint(command) {
				return nil, true
			}
			switch contract.ArgumentPolicy {
			case "raw":
				parts, ok = syntax.GuardedSafeFormatExpressions(operand)
				if !ok {
					return nil, false
				}
			case "eager":
				if strings.TrimSpace(operand) == "" {
					if contract.MinArity == 0 {
						return nil, true
					}
					return nil, false
				}
				parts, ok = syntax.SplitTopLevel(operand)
				if !ok {
					return nil, false
				}
			default:
				return nil, false
			}
		}
	}
	roots := make([]syntax.Ref, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if sourceContainsEvaluatedFormat(part) {
			return nil, false
		}
		expression, ok := parseExpressionIn(arena, part)
		if !ok {
			return nil, false
		}
		roots = append(roots, expression)
	}
	return roots, true
}

func guardedSafeCommandContract(command, operand string) (contracts.Contract, bool) {
	if !guardedSafeCommandHasNoScriptCallback(command) {
		return contracts.Contract{}, false
	}
	kind := contracts.VerifierCommandKind
	variants := contracts.LookupVerifierContracts(command, kind)
	if len(variants) == 0 {
		kind = contracts.VerifierMethodKind
		variants = contracts.LookupVerifierContracts(command, kind)
	}
	if len(variants) == 0 {
		return contracts.Contract{}, false
	}
	arity := 0
	policy := ""
	for _, variant := range variants {
		if variant.Contract.ArgumentPolicy == "raw" {
			policy = "raw"
			break
		}
	}
	if policy != "raw" && strings.TrimSpace(operand) != "" {
		arguments, ok := syntax.SplitTopLevel(operand)
		if !ok {
			return contracts.Contract{}, false
		}
		arity = len(arguments)
	}
	var selected []contracts.VerifierContractVariant
	for _, variant := range variants {
		contract := variant.Contract
		candidateArity := arity
		if contract.ArgumentPolicy == "raw" {
			candidateArity = 0
		}
		if candidateArity < contract.MinArity || contract.MaxArity >= 0 && candidateArity > contract.MaxArity ||
			!contracts.ContractArgumentsMatch(variant.Arguments, contract.MaxArity, candidateArity, nil) {
			continue
		}
		availability := variant.Availability
		if !availability.KnownEmueraEM || !availability.Known1824 || !availability.EmueraEM || !availability.Emuera1824 ||
			contract.Disposition != "modeled" || contract.Transfer != "none" || len(contract.MutationTargets) != 0 ||
			(contract.ArgumentPolicy != "raw" && contract.ArgumentPolicy != "eager") {
			return contracts.Contract{}, false
		}
		selected = append(selected, variant)
	}
	joined, ok := contracts.JoinVerifierContracts(selected)
	if !ok || len(selected) == 0 {
		return contracts.Contract{}, false
	}
	return joined, true
}

func guardedSafeCommandHasNoScriptCallback(command string) bool {
	if runtimePlainPrint(command) || runtimeFormattedOutput(command) || command == "PRINTS" {
		return true
	}
	switch command {
	case "SETCOLOR", "SETCOLORBYNAME", "RESETCOLOR", "SETBGCOLOR", "SETBGCOLORBYNAME", "RESETBGCOLOR":
		return true
	default:
		return false
	}
}

func guardedSafeMethodCall(name string, arity int) bool {
	variants := contracts.LookupVerifierContracts(name, contracts.VerifierMethodKind)
	if len(variants) == 0 {
		return false
	}
	var applicable []contracts.VerifierContractVariant
	for _, variant := range variants {
		contract := variant.Contract
		if arity < contract.MinArity || contract.MaxArity >= 0 && arity > contract.MaxArity ||
			!contracts.ContractArgumentsMatch(variant.Arguments, contract.MaxArity, arity, nil) {
			continue
		}
		availability := variant.Availability
		if !availability.KnownEmueraEM || !availability.Known1824 || !availability.EmueraEM || !availability.Emuera1824 ||
			contract.Disposition != "modeled" || contract.Effect != "pure-or-read" || contract.Transfer != "none" ||
			len(contract.MutationTargets) != 0 {
			return false
		}
		policy, known := contracts.LookupVerifierSummaryPolicy(name)
		if !known || !policy.Known || policy.EvaluatesSource || policy.Writes != "none" {
			return false
		}
		applicable = append(applicable, variant)
	}
	_, consistent := contracts.JoinVerifierContracts(applicable)
	return len(applicable) != 0 && consistent
}

func guardedSafeCaseExpressions(source string) ([]string, bool) {
	clauses, ok := syntax.SplitTopLevel(source)
	if !ok || len(clauses) == 0 {
		return nil, false
	}
	var expressions []string
	for _, clause := range clauses {
		clause = strings.TrimSpace(clause)
		if strings.HasPrefix(strings.ToUpper(clause), "IS ") {
			operator, operand := syntax.Comparison(strings.TrimSpace(clause[3:]))
			if operator == "" || operand == "" {
				return nil, false
			}
			expressions = append(expressions, operand)
			continue
		}
		left, right, ranged := syntax.SplitRange(clause)
		if strings.TrimSpace(left) == "" {
			return nil, false
		}
		expressions = append(expressions, strings.TrimSpace(left))
		if ranged {
			if strings.TrimSpace(right) == "" {
				return nil, false
			}
			expressions = append(expressions, strings.TrimSpace(right))
		}
	}
	return expressions, true
}

func guardedSafeFindAccess(roots []syntax.Ref, array string, ordinal int, policies ...pkpolicy.NamePolicy) (guardedSafeExpression, bool) {
	if ordinal < 0 {
		return guardedSafeExpression{}, false
	}
	policy := pkpolicy.DefaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	arrayName, arrayOK := policy.Normalize(pkpolicy.NameVariables, array)
	if !arrayOK || arrayName == "" {
		return guardedSafeExpression{}, false
	}
	seen := 0
	var found guardedSafeExpression
	var visit func(syntax.Ref, []forGuard)
	visit = func(expression syntax.Ref, guards []forGuard) {
		if !expression.Valid() || found.value.Valid() {
			return
		}
		node := expression.Node()
		expressionName, expressionOK := policy.Normalize(pkpolicy.NameVariables, expression.Symbol())
		if node.Kind == syntax.Array && expressionOK && expressionName == arrayName {
			if seen == ordinal {
				found = guardedSafeExpression{value: expression, guards: append([]forGuard(nil), guards...)}
				return
			}
			seen++
		}
		switch node.Kind {
		case syntax.Unary:
			visit(expression.Child(node.Left), guards)
		case syntax.Binary:
			if op := expression.Symbol(); op == "/" || op == "%" {
				visit(expression.Child(node.Right), guards)
				visit(expression.Child(node.Left), guards)
				return
			}
			left := expression.Child(node.Left)
			visit(left, guards)
			op := expression.Symbol()
			truth := op == "&&" || op == "!&"
			if contracts.BinaryFor(op).Lazy {
				visit(expression.Child(node.Right), appendGuard(guards, left, truth))
			} else {
				visit(expression.Child(node.Right), guards)
			}
		case syntax.Conditional:
			condition := expression.Child(node.Left)
			visit(condition, guards)
			visit(expression.Child(node.Right), appendGuard(guards, condition, true))
			visit(expression.Child(node.Third), appendGuard(guards, condition, false))
		case syntax.Array, syntax.Call:
			for index := range int(node.Count) {
				visit(expression.Arg(index), guards)
			}
		}
	}
	for _, root := range roots {
		visit(root, nil)
	}
	return found, found.value.Valid()
}

func guardedSafeScopeGuards(arena *syntax.Arena, witness RangeWitness) ([]forGuard, bool) {
	if witness.Execution == nil || witness.Execution.BodyIndex < 0 || witness.Execution.BodyIndex >= len(witness.Body) {
		return nil, false
	}
	target := witness.Execution.BodyIndex
	var stack []guardedSafeBranch
	var result []forGuard
	for index, source := range witness.Body {
		command, operand := sourceCommand(strings.TrimSpace(source))
		if index == target {
			for branchIndex, branch := range stack {
				if branch.kind != "IF" {
					continue
				}
				for _, condition := range branch.conditions {
					result = append(result, forGuard{expression: condition, truth: false})
				}
				if branch.hasCurrent {
					truth := true
					if branchIndex == len(stack)-1 && (command == "ELSEIF" || command == "ELSE") || branch.elseSeen {
						truth = false
					}
					result = append(result, forGuard{expression: branch.current, truth: truth})
				}
			}
			if index > 0 && len(witness.Execution.BodyLines) == len(witness.Body) {
				previous := strings.TrimSpace(witness.Body[index-1])
				previousCommand, previousOperand := sourceCommand(previous)
				if previousCommand == "SIF" && forExecutionPhysicallyAdjacent(witness.Execution.BodyLines, index-1, index) {
					if expression, ok := parseExpressionIn(arena, previousOperand); ok {
						result = append(result, forGuard{expression: expression, truth: true})
					} else {
						return nil, false
					}
				}
			}
			return result, true
		}
		switch command {
		case "IF":
			if expression, ok := parseExpressionIn(arena, operand); ok {
				stack = append(stack, guardedSafeBranch{kind: "IF", current: expression, hasCurrent: true})
			} else {
				return nil, false
			}
		case "ELSEIF":
			if len(stack) == 0 || stack[len(stack)-1].kind != "IF" || stack[len(stack)-1].elseSeen {
				return nil, false
			}
			branch := &stack[len(stack)-1]
			if branch.hasCurrent {
				branch.conditions = append(branch.conditions, branch.current)
			}
			branch.current, branch.hasCurrent = syntax.Ref{}, false
			if expression, ok := parseExpressionIn(arena, operand); ok {
				branch.current, branch.hasCurrent = expression, true
			} else {
				return nil, false
			}
		case "ELSE":
			if len(stack) == 0 || stack[len(stack)-1].kind != "IF" || stack[len(stack)-1].elseSeen || strings.TrimSpace(operand) != "" {
				return nil, false
			}
			branch := &stack[len(stack)-1]
			if branch.hasCurrent {
				branch.conditions = append(branch.conditions, branch.current)
			}
			branch.current, branch.hasCurrent, branch.elseSeen = syntax.Ref{}, false, true
		case "ENDIF":
			if len(stack) == 0 || stack[len(stack)-1].kind != "IF" {
				return nil, false
			}
			stack = stack[:len(stack)-1]
		case "SELECTCASE":
			if _, ok := parseExpressionIn(arena, operand); !ok {
				return nil, false
			}
			stack = append(stack, guardedSafeBranch{kind: "SELECTCASE"})
		case "CASE":
			if len(stack) == 0 || stack[len(stack)-1].kind != "SELECTCASE" || stack[len(stack)-1].caseElse {
				return nil, false
			}
		case "CASEELSE":
			if len(stack) == 0 || stack[len(stack)-1].kind != "SELECTCASE" || stack[len(stack)-1].caseElse || strings.TrimSpace(operand) != "" {
				return nil, false
			}
			stack[len(stack)-1].caseElse = true
		case "ENDSELECT":
			if len(stack) == 0 || stack[len(stack)-1].kind != "SELECTCASE" || strings.TrimSpace(operand) != "" {
				return nil, false
			}
			stack = stack[:len(stack)-1]
		}
	}
	return nil, false
}

func guardedSafeBlockStructure(witness RangeWitness) bool {
	if witness.Execution == nil || witness.Execution.BodyIndex < 0 || witness.Execution.BodyIndex >= len(witness.Body) {
		return false
	}
	var stack []string
	elseSeen := make([]bool, 0)
	caseElse := make([]bool, 0)
	for index, source := range witness.Body {
		command, operand := sourceCommand(strings.TrimSpace(source))
		if command == "SIF" && index+1 < len(witness.Body) && len(witness.Execution.BodyLines) == len(witness.Body) &&
			forExecutionPhysicallyAdjacent(witness.Execution.BodyLines, index, index+1) {
			next, _ := sourceCommand(strings.TrimSpace(witness.Body[index+1]))
			if guardedSafeStructureCommand(next) {
				return false
			}
		}
		if index == witness.Execution.BodyIndex && !guardedSafeStructureCommand(command) && command != "CASE" {
			continue
		}
		switch command {
		case "IF":
			stack = append(stack, "IF")
			elseSeen = append(elseSeen, false)
			caseElse = append(caseElse, false)
		case "ELSEIF":
			if len(stack) == 0 || stack[len(stack)-1] != "IF" || elseSeen[len(elseSeen)-1] || strings.TrimSpace(operand) == "" {
				return false
			}
		case "ELSE":
			if len(stack) == 0 || stack[len(stack)-1] != "IF" || elseSeen[len(elseSeen)-1] || strings.TrimSpace(operand) != "" {
				return false
			}
			elseSeen[len(elseSeen)-1] = true
		case "ENDIF":
			if len(stack) == 0 || stack[len(stack)-1] != "IF" || strings.TrimSpace(operand) != "" {
				return false
			}
			stack, elseSeen, caseElse = stack[:len(stack)-1], elseSeen[:len(elseSeen)-1], caseElse[:len(caseElse)-1]
		case "SELECTCASE":
			if strings.TrimSpace(operand) == "" {
				return false
			}
			stack = append(stack, "SELECTCASE")
			elseSeen = append(elseSeen, false)
			caseElse = append(caseElse, false)
		case "CASE":
			if len(stack) == 0 || stack[len(stack)-1] != "SELECTCASE" || caseElse[len(caseElse)-1] {
				return false
			}
		case "CASEELSE":
			if len(stack) == 0 || stack[len(stack)-1] != "SELECTCASE" || caseElse[len(caseElse)-1] || strings.TrimSpace(operand) != "" {
				return false
			}
			caseElse[len(caseElse)-1] = true
		case "ENDSELECT":
			if len(stack) == 0 || stack[len(stack)-1] != "SELECTCASE" || strings.TrimSpace(operand) != "" {
				return false
			}
			stack, elseSeen, caseElse = stack[:len(stack)-1], elseSeen[:len(elseSeen)-1], caseElse[:len(caseElse)-1]
		}
	}
	return len(stack) == 0
}

func guardedSafeGuardIntervals(expression syntax.Ref, counter string, truth bool, domain []Interval, resolver *forExecutionGateResolver, caches ...*guardedSafeCallCache) ([]Interval, bool) {
	calls := guardedSafeCalls(resolver, caches)
	trueValues, falseValues, ok := guardedSafeBooleanDomains(expression, counter, domain, resolver, calls)
	if !ok {
		return nil, false
	}
	if truth {
		return trueValues, true
	}
	return falseValues, true
}

func guardedSafeBooleanDomains(expression syntax.Ref, counter string, domain []Interval, resolver *forExecutionGateResolver, caches ...*guardedSafeCallCache) ([]Interval, []Interval, bool) {
	calls := guardedSafeCalls(resolver, caches)
	domain = NormalizeIntervals(append([]Interval(nil), domain...))
	if len(domain) == 0 {
		return nil, nil, true
	}
	if truth, falsity, ok := forExecutionBooleanDomains(expression, counter, domain, resolver); ok {
		return truth, falsity, true
	}
	if !expression.Valid() {
		return nil, nil, false
	}
	node := expression.Node()
	if node.Kind == syntax.Unary && expression.Symbol() == "!" {
		truth, falsity, ok := guardedSafeBooleanDomains(expression.Child(node.Left), counter, domain, resolver, calls)
		return falsity, truth, ok
	}
	if node.Kind == syntax.Binary && expression.Symbol() == "&&" {
		leftTrue, leftFalse, ok := guardedSafeBooleanDomains(expression.Child(node.Left), counter, domain, resolver, calls)
		if !ok {
			return nil, nil, false
		}
		rightTrue, rightFalse, ok := guardedSafeBooleanDomains(expression.Child(node.Right), counter, leftTrue, resolver, calls)
		return rightTrue, NormalizeIntervals(append(leftFalse, rightFalse...)), ok
	}
	if node.Kind == syntax.Binary && expression.Symbol() == "||" {
		leftTrue, leftFalse, ok := guardedSafeBooleanDomains(expression.Child(node.Left), counter, domain, resolver, calls)
		if !ok {
			return nil, nil, false
		}
		rightTrue, rightFalse, ok := guardedSafeBooleanDomains(expression.Child(node.Right), counter, leftFalse, resolver, calls)
		return NormalizeIntervals(append(leftTrue, rightTrue...)), rightFalse, ok
	}
	if node.Kind == syntax.Binary && expression.Symbol() == "!&" {
		leftTrue, leftFalse, ok := guardedSafeBooleanDomains(expression.Child(node.Left), counter, domain, resolver, calls)
		if !ok {
			return nil, nil, false
		}
		rightTrue, rightFalse, ok := guardedSafeBooleanDomains(expression.Child(node.Right), counter, leftTrue, resolver, calls)
		return NormalizeIntervals(append(leftFalse, rightFalse...)), rightTrue, ok
	}
	if node.Kind == syntax.Binary && expression.Symbol() == "!|" {
		leftTrue, leftFalse, ok := guardedSafeBooleanDomains(expression.Child(node.Left), counter, domain, resolver, calls)
		if !ok {
			return nil, nil, false
		}
		rightTrue, rightFalse, ok := guardedSafeBooleanDomains(expression.Child(node.Right), counter, leftFalse, resolver, calls)
		return rightFalse, NormalizeIntervals(append(leftTrue, rightTrue...)), ok
	}
	if node.Kind == syntax.Conditional {
		conditionTrue, conditionFalse, ok := guardedSafeBooleanDomains(expression.Child(node.Left), counter, domain, resolver, calls)
		if !ok {
			return nil, nil, false
		}
		thenTrue, thenFalse, ok := guardedSafeBooleanDomains(expression.Child(node.Right), counter, conditionTrue, resolver, calls)
		if !ok {
			return nil, nil, false
		}
		elseTrue, elseFalse, ok := guardedSafeBooleanDomains(expression.Child(node.Third), counter, conditionFalse, resolver, calls)
		if !ok {
			return nil, nil, false
		}
		return NormalizeIntervals(append(thenTrue, elseTrue...)), NormalizeIntervals(append(thenFalse, elseFalse...)), true
	}
	if !guardedSafeExpressionCalls(expression, resolver, calls) {
		return nil, nil, false
	}
	return domain, append([]Interval(nil), domain...), true
}

func guardedSafeExpressionsHaveNoUserEffects(expressions []syntax.Ref, resolver *forExecutionGateResolver, caches ...*guardedSafeCallCache) bool {
	calls := guardedSafeCalls(resolver, caches)
	for _, expression := range expressions {
		if !guardedSafeExpressionCalls(expression, resolver, calls) {
			return false
		}
	}
	return true
}

func guardedSafeExpressionHasCatalogGate(expression syntax.Ref, counter string, resolver *forExecutionGateResolver) bool {
	if !expression.Valid() {
		return false
	}
	node := expression.Node()
	if node.Kind == syntax.Binary && isForExecutionRelation(expression.Symbol()) {
		left, right := expression.Child(node.Left), expression.Child(node.Right)
		if left.Node().Kind == syntax.Call && guardedSafeGateCallForCounter(left, right, counter, resolver) ||
			right.Node().Kind == syntax.Call && guardedSafeGateCallForCounter(right, left, counter, resolver) {
			return true
		}
	}
	for _, child := range []syntax.ID{node.Left, node.Right, node.Third} {
		if child != 0 && guardedSafeExpressionHasCatalogGate(expression.Child(child), counter, resolver) {
			return true
		}
	}
	for index := range int(node.Count) {
		if guardedSafeExpressionHasCatalogGate(expression.Arg(index), counter, resolver) {
			return true
		}
	}
	return false
}

func guardedSafeGateCallForCounter(call, other syntax.Ref, counter string, resolver *forExecutionGateResolver) bool {
	if !call.Valid() || call.Node().Kind != syntax.Call || call.Node().Count != 1 ||
		syntax.ExpressionCallCount(other) != 0 {
		return false
	}
	if _, ok := guardedSafeCatalogGate(call.Symbol(), resolver); !ok {
		return false
	}
	_, constant := regionConstant(other)
	_, actual := regionAffineOffset(call.Arg(0), counter, call.Arg(0).Policy())
	return constant && actual
}

func guardedSafeCatalogGate(name string, resolver *forExecutionGateResolver) (ReturnRegionsGate, bool) {
	return resolver.gate(name)
}

func guardedSafeExpressionCalls(expression syntax.Ref, resolver *forExecutionGateResolver, caches ...*guardedSafeCallCache) bool {
	if !expression.Valid() {
		return false
	}
	calls := guardedSafeCalls(resolver, caches)
	node := expression.Node()
	if node.Kind == syntax.Call {
		if !calls.allows(expression.Symbol(), int(node.Count), resolver) {
			return false
		}
	}
	for _, child := range []syntax.ID{node.Left, node.Right, node.Third} {
		if child != 0 && !guardedSafeExpressionCalls(expression.Child(child), resolver, calls) {
			return false
		}
	}
	for index := range int(node.Count) {
		if !guardedSafeExpressionCalls(expression.Arg(index), resolver, calls) {
			return false
		}
	}
	return node.Kind != syntax.Invalid
}

func guardedSafeControlTransfers(scope Scope, witness RangeWitness, expressionGuards []forGuard, resolver *forExecutionGateResolver, caches ...*guardedSafeCallCache) bool {
	if scope.source == nil || witness.Execution == nil {
		return false
	}
	calls := guardedSafeCalls(resolver, caches)
	start, end := scope.span.header+1, scope.span.next
	if start < 0 || end > scope.span.next || start > end {
		return false
	}
	for index := start; index < end; index++ {
		line := scope.source.lines[index]
		if !line.Active {
			continue
		}
		source := strings.TrimSpace(line.Text)
		if line.Ambiguous || line.ConditionalDepth != 0 || strings.HasPrefix(source, "@") {
			return false
		}
		if sourceWritesCounter(source, witness.Counter) || sourceCounterAliasCommand(source) ||
			sourceIsRefDeclaration(source) {
			return false
		}
		command, _ := sourceCommand(source)
		if guardedSafeControlTransfer(command) {
			return false
		}
		if !guardedSafeStatementPreservesCounter(source, witness, resolver, calls) {
			return false
		}
	}
	for _, guard := range expressionGuards {
		if !guardedSafeExpressionCalls(guard.expression, resolver, calls) {
			return false
		}
	}
	return true
}

func guardedSafeCounterIsPrivate(witness RangeWitness, counter string) bool {
	return guardedSafePrivateScalar(witness, counter)
}

func guardedSafePrivateScalar(witness RangeWitness, name string) bool {
	policy := pkpolicy.DefaultNamePolicy()
	if witness.source != nil {
		policy = witness.source.NamePolicy
	}
	var ok bool
	name, ok = policy.Normalize(pkpolicy.NameVariables, name)
	if !ok || name == "" {
		return false
	}
	if local, declared := witness.localScalars[name]; declared {
		return local
	}
	contract, ok := contracts.SystemVariable(strings.ToUpper(strings.TrimSpace(name)))
	return ok && contract.Modeled && contract.Writable && contract.Storage == contracts.VariableLocal && contract.Value == contracts.VariableInteger
}

func guardedSafeFunctionHasNoCounterAlias(scope Scope, counter string) bool {
	if scope.source == nil || scope.span.function < 0 || scope.span.function >= len(scope.source.lines) {
		return false
	}
	header := scope.source.lines[scope.span.function]
	if !header.Active || header.Ambiguous || header.ConditionalDepth != 0 {
		return false
	}
	name, parameters, ok := syntax.SignatureHeader(strings.TrimSpace(header.Text))
	if !ok || name == "" {
		return false
	}
	parameterParts, valid := syntax.SplitTopLevel(parameters)
	if !valid {
		return false
	}
	for _, parameter := range parameterParts {
		for _, field := range strings.Fields(strings.ToUpper(parameter)) {
			if field == "REF" {
				return false
			}
		}
	}
	for index := scope.span.function + 1; index < len(scope.source.lines); index++ {
		line := scope.source.lines[index]
		if !line.Active {
			continue
		}
		text := strings.TrimSpace(line.Text)
		if strings.HasPrefix(text, "@") {
			break
		}
		if line.Ambiguous || line.ConditionalDepth != 0 || sourceIsRefDeclaration(text) || sourceCounterAliasCommand(text) {
			return false
		}
	}
	return true
}

func guardedSafeControlTransfer(command string) bool {
	if counterSpecificCallCommand(command) {
		return true
	}
	switch command {
	case "GOTO", "GOTOFORM", "JUMP", "JUMPFORM", "CALLFORM", "CALLFORMF", "CALL", "CALLF", "TRYCALL", "TRYCALLF", "TRYCALLFORM", "TRYCALLFORMF",
		"TRYCGOTO", "TRYCGOTOFORM", "TRYCJUMP", "TRYCJUMPFORM", "TRYCALLLIST", "TRYJUMPLIST", "TRYGOTOLIST",
		"FOR", "NEXT", "WHILE", "WEND", "DO", "LOOP", "REPEAT", "REND", "TRY", "CATCH", "ENDCATCH",
		"DATA", "DATALIST", "ENDDATA", "ENDLIST", "NOSKIP", "ENDNOSKIP", "RETURN", "RETURNF", "BREAK", "CONTINUE":
		return true
	default:
		return false
	}
}

func guardedSafeStatementPreservesCounter(source string, witness RangeWitness, resolver *forExecutionGateResolver, caches ...*guardedSafeCallCache) bool {
	calls := guardedSafeCalls(resolver, caches)
	counter := witness.Counter
	if source == "" || strings.HasPrefix(source, ";") {
		return true
	}
	if sourceIsAssignment(source) {
		left, right, op, ok := syntax.StatementAssignmentParts(source, pkpolicy.DefaultSyntaxPolicy())
		if !ok {
			return false
		}
		policy := pkpolicy.DefaultNamePolicy()
		if resolver != nil && resolver.source != nil {
			policy = resolver.source.NamePolicy
		}
		arena := newExecutionArena(policy)
		target, parsed := syntax.Parse(arena, left, policy, pkpolicy.DefaultSyntaxPolicy())
		counterName, counterOK := policy.Normalize(pkpolicy.NameVariables, counter)
		targetName, targetOK := policy.Normalize(pkpolicy.NameVariables, target.Symbol())
		if !counterOK || !parsed || !targetOK || target.Node().Kind != syntax.Identifier || targetName == counterName ||
			strings.Contains(target.Symbol(), "@") || !guardedSafePrivateScalar(witness, target.Symbol()) {
			return false
		}
		if op == "++" || op == "--" {
			return strings.TrimSpace(right) == ""
		}
		value, parsed := syntax.Parse(arena, right, policy, pkpolicy.DefaultSyntaxPolicy())
		return parsed && guardedSafeExpressionCalls(value, resolver, calls)
	}
	trimmed := strings.TrimSpace(source)
	command, operand := sourceCommand(trimmed)
	if guardedSafeControlTransfer(command) {
		return false
	}
	if command == "IF" || command == "ELSEIF" || command == "SIF" || command == "SELECTCASE" || command == "CASE" {
		roots, ok := guardedSafeRoots(syntax.NewArena(), trimmed)
		return ok && guardedSafeExpressionsHaveNoUserEffects(roots, resolver, calls)
	}
	if command == "ELSE" || command == "ENDIF" || command == "CASEELSE" || command == "ENDSELECT" {
		return strings.TrimSpace(operand) == ""
	}
	roots, ok := guardedSafeRoots(syntax.NewArena(), trimmed)
	if !ok {
		return false
	}
	return guardedSafeExpressionsHaveNoUserEffects(roots, resolver, calls)
}

func guardedSafeStructureCommand(command string) bool {
	switch command {
	case "IF", "ELSEIF", "ELSE", "ENDIF", "SIF", "SELECTCASE", "CASE", "CASEELSE", "ENDSELECT",
		"BREAK", "CONTINUE", "RETURN", "RETURNF":
		return true
	default:
		return false
	}
}

func sourceIndexCounterOffset(source, counter string) (int, bool) {
	arena := syntax.NewArena()
	expression, ok := parseExpressionIn(arena, strings.TrimSpace(source))
	if !ok {
		return 0, false
	}
	offset, ok := regionAffineOffset(expression, counter, expression.Policy())
	return offset, ok
}

func sourceBoundGuardedSafeLoop(scope Scope) bool {
	if scope.source == nil || scope.span.function < 0 || scope.span.function >= len(scope.source.lines) {
		return false
	}
	functionStart := scope.span.function
	functionEnd := len(scope.source.lines)
	for line := functionStart + 1; line < len(scope.source.lines); line++ {
		current := scope.source.lines[line]
		if current.Active && strings.HasPrefix(strings.TrimSpace(current.Text), "@") {
			functionEnd = line
			break
		}
	}
	if scope.span.header < functionStart || scope.span.next >= functionEnd {
		return false
	}
	var nodes []string
	positions := make(map[int]int, functionEnd-functionStart)
	for line := functionStart; line < functionEnd; line++ {
		source := scope.source.lines[line]
		if !source.Active {
			continue
		}
		positions[line] = len(nodes)
		nodes = append(nodes, strings.TrimSpace(source.Text))
	}
	header, headerOK := positions[scope.span.header]
	next, nextOK := positions[scope.span.next]
	use, useOK := positions[scope.access]
	if !headerOK || !nextOK || !useOK || next <= header+1 || use <= header || use >= next {
		return false
	}
	body := append([]string(nil), nodes[header+1:next]...)
	return cfg.SourceBoundLoop(nodes, header, next, use, body)
}
