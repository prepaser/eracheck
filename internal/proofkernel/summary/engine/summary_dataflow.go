package engine

import (
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"

	"crypto/sha256"
	"encoding/hex"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"strconv"
	"strings"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	mutation2 "github.com/prepaser/eracheck/internal/proofkernel/mutation"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type summaryPostValues struct {
	locals              map[string]value2.Value
	refs                map[int]value2.Value
	detailed            summaryDetailedValues
	characterCount      value2.Value
	characterCountKnown bool
	resources           map[string]value2.Value
}

type summaryDataflowResult struct {
	effects                   uint64
	unknown                   uint64
	writes                    uint8
	mutations                 []mutation2.MutationTarget
	mayReturn                 bool
	reachable                 []bool
	returnValue               value2.Value
	returnKnown               bool
	expression                summaryExprRef
	dependencies              []uint64
	globalDependencies        []string
	globalElementDependencies []string
	pure                      bool
	refs                      map[int]value2.Value
	refKnown                  map[int]bool
	refElements               map[int]map[string]value2.Value
	refElementKnown           map[int]map[string]bool
	globals                   map[string]value2.Value
	globalKnown               map[string]bool
	characterCount            value2.Value
	characterCountKnown       bool
	resources                 map[string]value2.Value
	resourcesKnown            map[string]bool
}

// summaryDataflow keeps source-wide facts conservative while jointly
// propagating CFG reachability, post-state, and reachable return facts.
func summaryDataflow(
	function SummaryFunction,
	program summaryProgram,
	states map[string]summaryState,
	nonReturning []bool,
	compiled *graph.CompiledCFG,
) summaryDataflowResult {
	setSummaryNonReturning(function, summaryExecutableCalls(program, function.NamePolicy), states, nonReturning, program)
	result := summaryUnifiedCFGDataflow(function, program, states, nonReturning, compiled)
	result.effects, result.unknown, result.writes, result.mutations = summarySourceFacts(program, states, function.NamePolicy)
	return result
}

func summarySourceFacts(program summaryProgram, states map[string]summaryState, policies ...policy2.NamePolicy) (uint64, uint64, uint8, []mutation2.MutationTarget) {
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	effects, unknown, writes := program.effects, program.unknown, program.writes
	mutations := append([]mutation2.MutationTarget(nil), program.footprint...)
	for at := range program.calls {
		if len(program.live) > 0 && !program.live[at] {
			continue
		}
		calls := program.calls[at]
		paths := program.operationCallPaths(at, policy)
		live, dead := paths.live, paths.dead
		for _, call := range calls {
			target, targetOK := policy.Normalize(policy2.NameFunctions, call.Target)
			if !targetOK {
				continue
			}
			if dead[target] && !live[target] {
				continue
			}
			if callee, ok := states[target]; ok {
				effects |= callee.effects
				unknown |= callee.unknown
				writes |= callee.writes
			}
		}
		mutations = appendSummaryCallMutations(program, states, at, live, dead, mutations, policy)
	}
	for at := range program.callSites {
		if _, visited := program.calls[at]; visited {
			continue
		}
		if len(program.live) > 0 && !program.live[at] {
			continue
		}
		paths := program.operationCallPaths(at, policy)
		live, dead := paths.live, paths.dead
		mutations = appendSummaryCallMutations(program, states, at, live, dead, mutations, policy)
	}
	return effects, unknown, writes, mutation2.CanonicalMutationTargetsInPlaceWithPolicy(mutations, policy)
}

func appendSummaryCallMutations(program summaryProgram, states map[string]summaryState, at int, live, dead map[string]bool, mutations []mutation2.MutationTarget, policies ...policy2.NamePolicy) []mutation2.MutationTarget {
	for _, site := range program.callSites[at] {
		policy := defaultNamePolicy()
		if len(policies) != 0 {
			policy = policies[0]
		}
		target, targetOK := policy.Normalize(policy2.NameFunctions, site.target)
		if !targetOK {
			mutations = append(mutations, unknownMutableMutations...)
			continue
		}
		if dead[target] && !live[target] {
			continue
		}
		callee, ok := states[target]
		if !ok {
			mutations = append(mutations, unknownMutableMutations...)
			continue
		}
		mutations = appendSubstitutedMutationTargets(mutations, callee.mutations, program.callSiteActuals(site), program.mutation)
	}
	return mutations
}

func summaryExecutableCalls(program summaryProgram, policies ...policy2.NamePolicy) map[int][]SummaryCall {
	result := make(map[int][]SummaryCall, len(program.calls))
	for at := range program.calls {
		calls := summaryExecutableCallsAt(program, at, policies...)
		if len(calls) != 0 {
			result[at] = calls
		}
	}
	return result
}

func summaryExecutableCallsAt(program summaryProgram, at int, policies ...policy2.NamePolicy) []SummaryCall {
	calls := program.calls[at]
	if len(calls) == 0 || at < 0 || at >= len(program.operations) {
		return calls
	}
	paths := program.operationCallPaths(at, policies...)
	live, dead := paths.live, paths.dead
	if len(dead) == 0 {
		return calls
	}
	result := make([]SummaryCall, 0, len(calls))
	for _, call := range calls {
		target, ok := defaultNamePolicy().Normalize(policy2.NameFunctions, call.Target)
		if len(policies) != 0 {
			target, ok = policies[0].Normalize(policy2.NameFunctions, call.Target)
		}
		if !ok {
			continue
		}
		if dead[target] && !live[target] {
			continue
		}
		result = append(result, call)
	}
	return result
}

func summaryOperationCallPathsWithStates(
	op summaryOperation,
	operands []summaryExprRef,
	policy policy2.NamePolicy,
	profile value2.EngineProfile,
	states ...map[string]summaryState,
) (map[string]bool, map[string]bool) {
	var stateMap map[string]summaryState
	if len(states) != 0 {
		stateMap = states[0]
	}
	return summaryOperationCallPathsWithPolicy(op, operands, policy, profile, stateMap)
}

func summaryOperationCallPathsWithPolicy(
	op summaryOperation,
	operands []summaryExprRef,
	policy policy2.NamePolicy,
	profile value2.EngineProfile,
	states map[string]summaryState,
) (map[string]bool, map[string]bool) {
	live, dead := map[string]bool{}, map[string]bool{}
	merge := func(left, right map[string]bool, forceLive bool) {
		for name := range left {
			live[name] = true
			delete(dead, name)
		}
		for name := range right {
			if forceLive {
				live[name] = true
				delete(dead, name)
			} else if !live[name] {
				dead[name] = true
			}
		}
	}
	if op.assignment.valid {
		leftLive, leftDead := summaryExpressionCallPathsWithStates(op.assignment.target, policy, states, profile)
		merge(leftLive, leftDead, true)
		rightLive, rightDead := summaryExpressionCallPathsWithStates(op.assignment.value, policy, states, profile)
		merge(rightLive, rightDead, false)
		return live, dead
	}
	command := key(op.command)
	start := 0
	if summaryDirectCallCommand(command, profile) {
		if op.target != "" {
			if target, ok := policy.Normalize(policy2.NameFunctions, op.target); ok {
				live[target] = true
			}
		}
		start = 1
	}
	for _, expression := range operands[min(start, len(operands)):] {
		currentLive, currentDead := summaryExpressionCallPathsWithStates(expression, policy, states, profile)
		merge(currentLive, currentDead, false)
	}
	return live, dead
}

func summaryExpressionCallPathsWithStates(
	expression summaryExprRef,
	policy policy2.NamePolicy,
	states map[string]summaryState,
	profile value2.EngineProfile,
) (map[string]bool, map[string]bool) {
	live, dead := map[string]bool{}, map[string]bool{}
	var visit func(summaryExprRef, bool)
	visit = func(current summaryExprRef, unreachable bool) {
		if !current.valid() {
			return
		}
		node := current.node()
		mark := func(name string) {
			var ok bool
			name, ok = policy.Normalize(policy2.NameFunctions, name)
			if !ok || name == "" {
				return
			}
			if unreachable {
				dead[name] = true
			} else {
				live[name] = true
			}
		}
		switch node.kind {
		case sourceCall:
			mark(current.symbol())
			_, possible := summaryCallArgumentLimits(current, node, states, profile)
			for index := range possible {
				visit(current.arg(index), unreachable)
			}
		case sourceUnary:
			visit(current.child(node.left), unreachable)
		case sourceBinary:
			visit(current.child(node.left), unreachable)
			value, known := evalCompactSourceConstant(current.child(node.left))
			if _, short := pksyntax.ShortCircuit(current.symbol(), value); known && short {
				visit(current.child(node.right), true)
			} else {
				visit(current.child(node.right), unreachable)
			}
		case sourceConditional:
			visit(current.child(node.left), unreachable)
			value, known := evalCompactSourceConstant(current.child(node.left))
			switch {
			case !known || !value.Constant():
				visit(current.child(node.right), unreachable)
				visit(current.child(node.third), unreachable)
			case value.Min != 0:
				visit(current.child(node.right), unreachable)
				visit(current.child(node.third), true)
			default:
				visit(current.child(node.right), true)
				visit(current.child(node.third), unreachable)
			}
		case sourceArray:
			for index := 0; index < int(node.count); index++ {
				visit(current.arg(index), unreachable)
			}
		}
	}
	visit(expression, false)
	return live, dead
}

type summaryUnifiedCFGFlow struct {
	function        SummaryFunction
	program         summaryProgram
	states          map[string]summaryState
	nonReturning    []bool
	compiled        *graph.CompiledCFG
	context         summaryPostContext
	values          []summaryPostValues
	known           []bool
	queued          []bool
	queue           []int
	result          summaryDataflowResult
	returns         summaryReturnAccumulator
	completionFault bool
}

func summaryUnifiedCFGDataflow(
	function SummaryFunction,
	program summaryProgram,
	states map[string]summaryState,
	nonReturning []bool,
	compiled *graph.CompiledCFG,
) summaryDataflowResult {
	if compiled == nil || compiled.NodeCount() < 1 {
		return summaryDataflowResult{}
	}
	hasRef := false
	for _, ref := range function.RefParameters {
		hasRef = hasRef || ref
	}
	globals := summaryGlobalDeclarationsForFunction(function)
	detailed := len(function.ClaimRefElements) > 0 || len(function.ClaimGlobalValues) > 0 ||
		summaryNeedsDetailedFlow(program, function, states, globals)
	flow := summaryUnifiedCFGFlow{
		function: function, program: program, states: states, nonReturning: nonReturning, compiled: compiled,
		context: summaryPostContext{
			function: function, program: program, states: states, globals: globals,
			hasRef: hasRef, detailed: detailed,
			locals: summaryFunctionLocalReturnFacts(program, function),
		},
		values:  make([]summaryPostValues, compiled.NodeCount()),
		known:   make([]bool, compiled.NodeCount()),
		queued:  make([]bool, compiled.NodeCount()),
		returns: summaryReturnAccumulator{expressionKnown: true, pure: program.unknown == 0 && len(summaryFormalMutations(function)) == 0},
	}
	flow.enqueue(0)
	flow.run()
	return flow.finish()
}

func summaryVariableKey(policy policy2.NamePolicy, name string) (string, bool) {
	normalized, ok := policy.Normalize(policy2.NameVariables, name)
	return normalized, ok && normalized != ""
}

func summarySourceLocalVariables(function SummaryFunction) map[string]bool {
	locals := map[string]bool{}
	for _, pseudo := range []string{"LOCAL", "LOCALS", "ARG", "ARGS"} {
		if name, ok := summaryVariableKey(function.NamePolicy, pseudo); ok {
			locals[name] = true
		}
	}
	parameterTargets := summaryFunctionParameterTargets(function)
	parameters := map[string]int{}
	refParameters := map[string]bool{}
	for index, parameter := range parameterTargets {
		name, ok := summaryVariableKey(function.NamePolicy, parameter)
		if !ok || name == "" {
			continue
		}
		parameters[name]++
		if index < len(function.RefParameters) && function.RefParameters[index] {
			refParameters[name] = true
			delete(locals, name)
		} else if !summaryGlobalFormal(function, parameter) {
			locals[name] = true
		}
	}
	for name, count := range parameters {
		if count != 1 {
			delete(locals, name)
		}
	}
	declarations := map[string]int{}
	sourceDeclarations, sourceComplete := summaryFunctionSourceDeclarations(function)
	if !sourceComplete {
		return locals
	}
	for _, declaration := range sourceDeclarations {
		name, ok := summarySourceLocalDeclaration(declaration.Source, function.NamePolicy)
		if ok {
			declarations[name]++
		}
	}
	for name, count := range declarations {
		if count == 1 && !refParameters[name] {
			locals[name] = true
		} else {
			delete(locals, name)
		}
	}
	return locals
}

func summaryFunctionSourceDeclarations(function SummaryFunction) ([]proofsource.GlobalDeclaration, bool) {
	path, headerLine, ok := summarySourceIdentityLocation(function.DefinitionIdentity)
	if !ok || function.DefinitionEndLine < headerLine || function.SourceLineCount != len(function.SourceLines) {
		return nil, false
	}
	var declarations []proofsource.GlobalDeclaration
	previousEnd := headerLine
	node := 0
	for index, line := range function.SourceLines {
		linePath, sourceLine, valid := summarySourceIdentityLocation(line.Identity)
		if line.Index != index || !valid || linePath != path || sourceLine <= previousEnd ||
			line.EndLine < sourceLine || line.EndLine > function.DefinitionEndLine {
			return nil, false
		}
		digest := sha256.Sum256([]byte(line.Source))
		var encoded [sha256.Size * 2]byte
		hex.Encode(encoded[:], digest[:])
		if line.SHA256 != string(encoded[:]) {
			return nil, false
		}
		previousEnd = line.EndLine
		if !line.Active {
			continue
		}
		if line.Ambiguous {
			return nil, false
		}
		if node < len(function.CFG.Nodes) && function.CFG.Nodes[node].Source == line.Source {
			node++
			continue
		}
		trimmed := strings.TrimSpace(line.Source)
		command, _ := sourceCommand(trimmed)
		if command == "" || strings.HasPrefix(trimmed, ";") || strings.HasPrefix(command, "#") {
			continue
		}
		return nil, false
	}
	if node != len(function.CFG.Nodes) || previousEnd != function.DefinitionEndLine {
		return nil, false
	}
	for _, line := range function.SourceLines {
		if !line.Active || line.Ambiguous {
			continue
		}
		command, _ := sourceCommand(strings.TrimSpace(line.Source))
		if command != "#DIM" && command != "#DIMS" {
			continue
		}
		declarations = append(declarations, proofsource.GlobalDeclaration{
			Identity: line.Identity, Source: line.Source, SHA256: line.SHA256,
		})
	}
	return declarations, true
}

func summarySourceIdentityLocation(identity string) (string, int, bool) {
	separator := strings.LastIndexByte(identity, ':')
	if separator <= 0 || separator == len(identity)-1 {
		return "", 0, false
	}
	line, err := strconv.Atoi(identity[separator+1:])
	if err != nil || line <= 0 {
		return "", 0, false
	}
	return identity[:separator], line, true
}

func summarySourceLocalDeclaration(source string, policies ...policy2.NamePolicy) (string, bool) {
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	command, rest := sourceCommand(strings.TrimSpace(source))
	if command != "#DIM" && command != "#DIMS" {
		return "", false
	}
	before, _, hasDimensions := strings.Cut(rest, ",")
	if hasDimensions {
		return "", false
	}
	before, _, hasInitializer := strings.Cut(before, "=")
	if hasInitializer {
		return "", false
	}
	fields := strings.Fields(before)
	if len(fields) == 0 {
		return "", false
	}
	dynamic := false
	for _, modifier := range fields[:len(fields)-1] {
		switch key(modifier) {
		case "DYNAMIC":
			if dynamic {
				return "", false
			}
			dynamic = true
		default:
			return "", false
		}
	}
	if !dynamic {
		return "", false
	}
	name := fields[len(fields)-1]
	expression, ok := newSummaryExpressionCache(policy).parse(name)
	if !ok || !expression.valid() || expression.node().kind != sourceIdentifier ||
		!policy.Equal(policy2.NameVariables, expression.symbol(), name) {
		return "", false
	}
	return summaryVariableKey(policy, name)
}

func summaryFunctionLocalReturnFacts(program summaryProgram, function SummaryFunction) map[string]bool {
	policy := function.NamePolicy
	returned := map[string]bool{}
	for _, op := range program.operations {
		if op.command == "RETURNF" {
			summaryExpressionNames(op.expression, func(name string) {
				if normalized, ok := summaryVariableKey(policy, name); ok {
					returned[normalized] = true
				}
			})
		}
	}
	if len(returned) == 0 {
		return nil
	}
	readsAssignment := false
	for _, op := range program.operations {
		if op.assignment.valid && (op.assignment.operator == "=" || op.assignment.operator == "'=") && op.assignment.target.valid() &&
			op.assignment.target.node().kind == sourceIdentifier && func() bool {
			name, ok := summaryVariableKey(policy, op.assignment.target.symbol())
			return ok && returned[name]
		}() {
			readsAssignment = true
			break
		}
	}
	if !readsAssignment {
		return nil
	}
	locals := summarySourceLocalVariables(function)
	assigned := map[string]bool{}
	for _, op := range program.operations {
		if name := summaryLocalAssignmentTarget(op, locals, policy); name != "" {
			assigned[name] = true
		}
	}
	if len(assigned) == 0 {
		return nil
	}
	needed := map[string]bool{}
	for _, op := range program.operations {
		if op.command == "RETURNF" {
			summaryExpressionNames(op.expression, func(name string) {
				name, ok := summaryVariableKey(policy, name)
				if ok && assigned[name] {
					needed[name] = true
				}
			})
		}
	}
	for changed := true; changed; {
		changed = false
		for _, op := range program.operations {
			target := summaryLocalAssignmentTarget(op, locals, policy)
			if target == "" || !needed[target] {
				continue
			}
			summaryExpressionNames(op.assignment.value, func(name string) {
				name, ok := summaryVariableKey(policy, name)
				if ok && assigned[name] && !needed[name] {
					needed[name] = true
					changed = true
				}
			})
		}
	}
	if len(needed) == 0 {
		return nil
	}
	return needed
}

func summaryLocalAssignmentTarget(op summaryOperation, locals map[string]bool, policies ...policy2.NamePolicy) string {
	if !op.assignment.valid || op.assignment.operator != "=" && op.assignment.operator != "'=" || !op.assignment.target.valid() ||
		op.assignment.target.node().kind != sourceIdentifier {
		return ""
	}
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	name, ok := summaryVariableKey(policy, op.assignment.target.symbol())
	if !ok {
		return ""
	}
	if locals[name] {
		return name
	}
	return ""
}

func summaryExpressionNames(expression summaryExprRef, visit func(string)) {
	if !expression.valid() {
		return
	}
	node := expression.node()
	switch node.kind {
	case sourceIdentifier:
		visit(expression.symbol())
	case sourceArray:
		visit(expression.symbol())
		for index := range int(node.count) {
			summaryExpressionNames(expression.arg(index), visit)
		}
	case sourceCall:
		for index := range int(node.count) {
			summaryExpressionNames(expression.arg(index), visit)
		}
	case sourceUnary:
		summaryExpressionNames(expression.child(node.left), visit)
	case sourceBinary:
		summaryExpressionNames(expression.child(node.left), visit)
		summaryExpressionNames(expression.child(node.right), visit)
	case sourceConditional:
		summaryExpressionNames(expression.child(node.left), visit)
		summaryExpressionNames(expression.child(node.right), visit)
		summaryExpressionNames(expression.child(node.third), visit)
	}
}

func summaryNeedsDetailedFlow(program summaryProgram, function SummaryFunction, states map[string]summaryState, globals map[string]bool) bool {
	hasRef := false
	for _, ref := range function.RefParameters {
		hasRef = hasRef || ref
	}
	if len(globals) == 0 && !hasRef {
		return false
	}
	for at, op := range program.operations {
		if op.assignment.valid {
			if ref, _, global, ok := classifySummaryDetailedTarget(op.assignment.target, function, globals, states); ok && (ref >= 0 || global != "") {
				return true
			}
		}
		if (len(globals) != 0 || hasRef) && len(summaryExecutableCallsAt(program, at, function.NamePolicy)) != 0 {
			return true
		}
	}
	return false
}

func (f *summaryUnifiedCFGFlow) enqueue(at int) {
	if at < 0 || at >= len(f.known) {
		return
	}
	if !f.known[at] {
		f.known[at] = true
	}
	if !f.queued[at] {
		f.queue = append(f.queue, at)
		f.queued[at] = true
	}
}

func (f *summaryUnifiedCFGFlow) run() {
	for len(f.queue) > 0 {
		at := f.queue[0]
		f.queue = f.queue[1:]
		f.queued[at] = false
		out := transferSummaryPostValue(at, f.context, f.values[at])
		if at < len(f.nonReturning) && f.nonReturning[at] || f.compiled.IsNonReturning(at) {
			continue
		}
		for _, raw := range f.compiled.Successors(at) {
			target := int(raw)
			candidate := out
			if target <= at && len(candidate.locals) != 0 {
				candidate = cloneSummaryPostValues(candidate)
				clear(candidate.locals)
			}
			if f.known[target] {
				candidate = intersectSummaryPostValues(f.values[target], candidate)
			}
			if f.known[target] && sameSummaryPostValues(f.values[target], candidate) {
				continue
			}
			f.values[target] = candidate
			f.enqueue(target)
		}
	}
}

func (f *summaryUnifiedCFGFlow) observe(at int) {
	exit := len(f.function.CFG.Nodes)
	if at == exit {
		f.result.mayReturn = true
		f.returns.implicit(f.function.StringReturn)
		return
	}
	if at < 0 || at >= len(f.program.operations) {
		return
	}
	op := f.program.operations[at]
	if summaryOperationFault(op, f.program.operationOperands(op), f.function, f.states) {
		f.completionFault = true
	}
	if summaryReturnCommand(op.command) &&
		!(at < len(f.nonReturning) && f.nonReturning[at] || f.compiled.IsNonReturning(at)) {
		f.result.mayReturn = true
	}
	f.returns.consume(op, f.function, f.states, summaryReturnEnvironment(f.function, f.values[at]))
	directAliasWrite, uncertainAliasWrite, _ := summaryAliasedStorageWrite(at, op, f.context)
	if op.assignment.valid || directAliasWrite || uncertainAliasWrite ||
		len(f.program.operationMutations(op)) != 0 || summaryCallWritesAliasableStorage(at, f.context) {
		f.returns.expressionKnown = false
	}
	if summaryTailMayReturn(summaryExecutableCallsAt(f.program, at, f.function.NamePolicy), f.states) || op.unknownCall && strings.Contains(key(op.command), "JUMP") {
		f.result.mayReturn = true
	}
}

func (f *summaryUnifiedCFGFlow) finish() summaryDataflowResult {
	f.returns = summaryReturnAccumulator{expressionKnown: true, pure: f.program.unknown == 0 && len(summaryFormalMutations(f.function)) == 0}
	f.result.mayReturn = false
	f.completionFault = false
	for at, known := range f.known {
		if known {
			f.observe(at)
		}
	}
	post, found := summaryPostExitValues(f.function, f.values, f.known)
	if found {
		result := summaryPostResult(post, f.known)
		result.mayReturn = f.result.mayReturn
		f.result = result
	} else {
		f.result.reachable = f.known
	}
	f.result.returnValue, f.result.returnKnown, f.result.expression,
		f.result.dependencies, f.result.globalDependencies,
		f.result.globalElementDependencies, f.result.pure = f.returns.result()
	if f.completionFault {
		f.result = summaryDataflowResult{mayReturn: f.result.mayReturn, reachable: f.known}
	}
	return f.result
}
