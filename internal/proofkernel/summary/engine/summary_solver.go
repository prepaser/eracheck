package engine

import (
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	mutation "github.com/prepaser/eracheck/internal/proofkernel/mutation"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"math/bits"
	"slices"
	"sort"
	"strconv"
	"strings"

	gate "github.com/prepaser/eracheck/internal/proofkernel/summary/gate"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type summaryState struct {
	// Signature metadata is immutable while the summary lattice is solved.
	summaryParameterMetadata
	namePolicy                policy2.NamePolicy
	profile                   value2.EngineProfile
	debug                     bool
	literalZeroReturn         bool
	effects                   uint64
	unknown                   uint64
	writes                    uint8
	mutations                 []mutation.MutationTarget
	mayReturn                 bool
	normalCompletion          bool
	returnValue               value2.Value
	returnKnown               bool
	returnInvariant           bool
	returnWidened             bool
	expressionWidened         bool
	expression                summaryExprRef
	dependencies              []uint64
	globalDependencies        []string
	globalElementDependencies []string
	pure                      bool
	refValues                 map[int]value2.Value
	refKnown                  map[int]bool
	refElements               map[int]map[string]value2.Value
	refElementKnown           map[int]map[string]bool
	globalValues              map[string]value2.Value
	globalKnown               map[string]bool
	characterCount            value2.Value
	characterCountKnown       bool
	characterCountCertified   bool
	resources                 map[string]value2.Value
	resourcesKnown            map[string]bool
	resourcesCertified        map[string]bool
}

type summaryParsedExpression struct {
	expression summaryExprRef
	ok         bool
}

type summaryExpressionCache struct {
	arena  summaryExprArena
	parsed map[string]summaryParsedExpression
	policy policy2.NamePolicy
	syntax policy2.SyntaxPolicy
}

func (c *summaryExpressionCache) bindPolicies(names policy2.NamePolicy, syntax policy2.SyntaxPolicy) bool {
	if c == nil {
		return false
	}
	if len(c.parsed) != 0 && (c.policy.Revision() != names.Revision() || c.syntax.Revision() != syntax.Revision()) {
		return false
	}
	c.policy, c.syntax = names, syntax
	return true
}

func newSummaryExpressionCache(policies ...policy2.NamePolicy) *summaryExpressionCache {
	cache := &summaryExpressionCache{parsed: map[string]summaryParsedExpression{}}
	if len(policies) > 0 {
		cache.policy = policies[0]
	}
	return cache
}

func (c *summaryExpressionCache) parse(source string) (summaryExprRef, bool) {
	if c == nil {
		return summaryExprRef{}, false
	}
	if parsed, exists := c.parsed[source]; exists {
		return parsed.expression, parsed.ok
	}
	expression, ok := parseSummaryExpressionWithPolicies(&c.arena, source, c.policy, c.syntax)
	c.parsed[source] = summaryParsedExpression{expression: expression, ok: ok}
	return expression, ok
}

func VerifySummaries(functions []SummaryFunction, external map[string]*SummaryCapability) bool {
	verified := VerifySummaryClaims(functions, external)
	for _, function := range functions {
		name, ok := function.NamePolicy.Normalize(policy2.NameFunctions, function.Name)
		if !ok || name == "" || verified[name].Fields&SummaryCallSafetyFields != SummaryCallSafetyFields {
			return false
		}
	}
	return true
}

func VerifySummaryFields(functions []SummaryFunction, external map[string]*SummaryCapability) map[string]SummaryField {
	claims := VerifySummaryClaims(functions, external)
	fields := make(map[string]SummaryField, len(claims))
	for name, claim := range claims {
		fields[name] = claim.Fields
	}
	return fields
}

type summaryVerificationContext struct {
	expressions          *summaryExpressionCache
	sourceRevisions      map[string]proofsource.Revision
	states               map[string]summaryState
	metadata             map[string]summaryParameterMetadata
	nonReturning         map[string][]bool
	compiled             map[string]*graph.CompiledCFG
	programs             map[string]summaryProgram
	functionByName       map[string]SummaryFunction
	sourceFunctionByName map[string]SummaryFunction
	reverseCalls         map[string][]string
	callClaims           map[string]bool
	nameCounts           map[string]int
	recursive            map[string]bool
	recursiveComponents  [][]string
	externalPure         map[string]gate.PureFunctionToken
	metrics              *summarySolverMetrics
	completion           map[string]bool
	namePolicy           policy2.NamePolicy
	external             map[string]*SummaryCapability
	batchDependencies    *summaryBatchDependencySnapshot
}

// summaryParameterMetadata is immutable for the lifetime of one verification
// context. It is embedded in summaryState so SCC transfers only carry its
// slice headers while updating the mutable lattice.
type summaryParameterMetadata struct {
	parameters        []string
	parameterTargets  []string
	parameterKinds    []value2.ValueKind
	refParameters     []bool
	parameterDefaults []string
	parameterOptional []bool
	refDimensions     [][]int
	directRefReturn   bool
	signature         bool
	globalBindings    []string
}

func newSummaryParameterMetadata(function SummaryFunction) summaryParameterMetadata {
	return summaryParameterMetadata{
		parameters:        append([]string(nil), function.Parameters...),
		parameterTargets:  append([]string(nil), function.ParameterTargets...),
		parameterKinds:    summaryParameterKinds(function),
		refParameters:     append([]bool(nil), function.RefParameters...),
		parameterDefaults: append([]string(nil), function.ParameterDefaults...),
		parameterOptional: append([]bool(nil), function.ParameterOptional...),
		refDimensions:     summaryReferenceDimensions(function),
		directRefReturn:   summaryDirectRefReturn(function),
		signature:         verifySummarySignature(function),
	}
}

func (m summaryParameterMetadata) apply(state summaryState) summaryState {
	state.summaryParameterMetadata = m
	return state
}

func (c *summaryVerificationContext) signatureFor(function SummaryFunction) bool {
	if c.nameCounts[c.functionKey(function.Name)] != 1 {
		return verifySummarySignature(function)
	}
	return c.metadata[c.functionKey(function.Name)].signature
}

func (c *summaryVerificationContext) metadataFor(function SummaryFunction) summaryParameterMetadata {
	if c.nameCounts[c.functionKey(function.Name)] != 1 {
		return newSummaryParameterMetadata(function)
	}
	return c.metadata[c.functionKey(function.Name)]
}

func (c *summaryVerificationContext) functionKey(name string) string {
	value, ok := c.namePolicy.Normalize(policy2.NameFunctions, name)
	if !ok {
		return ""
	}
	return value
}

type summarySolverMetrics struct {
	transfers, promotions int
}

func newSummaryVerification(
	functions []SummaryFunction,
	external map[string]*SummaryCapability,
) *summaryVerificationContext {
	return newSummaryVerificationTimed(functions, external, nil)
}

func newSummaryVerificationTimed(functions []SummaryFunction, external map[string]*SummaryCapability, timings *SummaryTimings) *summaryVerificationContext {
	for index := range functions {
		functions[index] = bindSummaryDeclarationIndex(functions[index])
	}
	context := &summaryVerificationContext{
		expressions:          newSummaryExpressionCache(),
		states:               make(map[string]summaryState, len(functions)+len(external)),
		metadata:             make(map[string]summaryParameterMetadata, len(functions)),
		nonReturning:         make(map[string][]bool, len(functions)),
		compiled:             make(map[string]*graph.CompiledCFG, len(functions)),
		programs:             make(map[string]summaryProgram, len(functions)),
		functionByName:       make(map[string]SummaryFunction, len(functions)),
		sourceFunctionByName: make(map[string]SummaryFunction, len(functions)),
		reverseCalls:         make(map[string][]string, len(functions)),
		callClaims:           make(map[string]bool, len(functions)),
		nameCounts:           make(map[string]int, len(functions)),
		recursive:            make(map[string]bool, len(functions)),
		externalPure:         make(map[string]gate.PureFunctionToken),
		external:             cloneSummaryCapabilities(external),
	}
	if len(functions) > 0 {
		context.namePolicy = functions[0].NamePolicy
		context.expressions.policy = context.namePolicy
		context.expressions.syntax = functions[0].SyntaxPolicy
	}
	context.expressions.arena.shadowed = summaryFunctionShadowNames(functions, context.namePolicy)
	context.importCapabilities(functions, external, timings)
	context.externalPure = importedPureHelpers(functions)
	for _, function := range functions {
		context.nameCounts[context.functionKey(function.Name)]++
		metadata := newSummaryParameterMetadata(function)
		name := context.functionKey(function.Name)
		context.metadata[name] = metadata
		context.states[name] = metadata.apply(summaryState{
			namePolicy: function.NamePolicy,
			profile:    function.Profile,
			debug:      function.Debug,
		})
	}
	for i := range functions {
		function := functions[i]
		program := compileSummaryProgram(function, context.states, context.expressions)
		name := context.functionKey(function.Name)
		context.programs[name] = program
		context.callClaims[name] = sameSummaryCalls(function.Calls, program.calls)
		context.sourceFunctionByName[name] = function
		functions[i].Calls = program.calls
		state := context.metadataFor(function).apply(summaryState{
			namePolicy: function.NamePolicy,
			profile:    function.Profile,
			debug:      function.Debug,
			effects:    program.effects, unknown: program.unknown,
			writes:    program.writes,
			mutations: append([]mutation.MutationTarget(nil), program.footprint...),
		})
		context.states[name] = state
		context.nonReturning[name] = make([]bool, len(function.CFG.Nodes))
		context.compiled[name] = CompileOwned(&functions[i].CFG)
		context.functionByName[name] = functions[i]
	}
	context.batchDependencies = buildSummaryBatchDependencySnapshot(context.functionByName, context.programs, context.functionKey)
	for owner, program := range context.programs {
		callsByNode := program.calls
		for _, calls := range callsByNode {
			for _, call := range calls {
				target := context.functionKey(call.Target)
				if _, internal := context.functionByName[target]; internal {
					context.reverseCalls[target] = append(context.reverseCalls[target], owner)
				}
			}
		}
	}
	for target, callers := range context.reverseCalls {
		sort.Strings(callers)
		unique := callers[:0]
		for _, caller := range callers {
			if len(unique) == 0 || unique[len(unique)-1] != caller {
				unique = append(unique, caller)
			}
		}
		context.reverseCalls[target] = unique
	}
	context.markRecursiveFunctions()
	context.seedRecursiveReturnValues()
	return context
}

func summaryFunctionShadowNames(functions []SummaryFunction, policy policy2.NamePolicy) map[string]bool {
	shadowed := map[string]bool{}
	catalogs := make([]*proofsource.DeclarationCatalog, 0, len(functions))
	contexts := map[*proofsource.DeclarationCatalog]*graph.Context{}
	seen := map[*proofsource.DeclarationCatalog]bool{}
	for _, function := range functions {
		catalog := summaryFunctionCatalog(function)
		if catalog == nil || seen[catalog] {
			continue
		}
		seen[catalog] = true
		catalogs = append(catalogs, catalog)
		contexts[catalog] = summaryFunctionContext(function)
	}
	if len(catalogs) == 1 && contexts[catalogs[0]] != nil {
		if authority, ok := catalogs[0].IssueFunctionShadowAuthority(); ok && authority.PolicyRevision() == policy.Revision() {
			return contexts[catalogs[0]].ShadowNames(authority)
		}
	}
	for _, catalog := range catalogs {
		authority, ok := catalog.IssueFunctionShadowAuthority()
		if !ok {
			continue
		}
		for _, name := range authority.Names() {
			if authority.PolicyRevision() == policy.Revision() {
				shadowed[name] = true
			} else if normalized, known := policy.Normalize(policy2.NameFunctions, name); known && normalized != "" {
				shadowed[normalized] = true
			}
		}
	}
	return shadowed
}

func (c *summaryVerificationContext) markRecursiveFunctions() {
	adjacency := make(map[string][]string, len(c.programs))
	for target, callers := range c.reverseCalls {
		if _, internal := c.programs[target]; !internal {
			continue
		}
		for _, caller := range callers {
			if _, internal := c.programs[caller]; internal {
				adjacency[caller] = append(adjacency[caller], target)
			}
		}
	}
	for owner, targets := range adjacency {
		sort.Strings(targets)
		adjacency[owner] = slices.Compact(targets)
	}

	index := 0
	indices := make(map[string]int, len(adjacency))
	lowlink := make(map[string]int, len(adjacency))
	stack := make([]string, 0, len(adjacency))
	onStack := make(map[string]bool, len(adjacency))
	var visit func(string)
	visit = func(name string) {
		indices[name] = index
		lowlink[name] = index
		index++
		stack = append(stack, name)
		onStack[name] = true
		for _, target := range adjacency[name] {
			if _, found := indices[target]; !found {
				visit(target)
				if lowlink[target] < lowlink[name] {
					lowlink[name] = lowlink[target]
				}
			} else if onStack[target] && indices[target] < lowlink[name] {
				lowlink[name] = indices[target]
			}
		}
		if lowlink[name] != indices[name] {
			return
		}
		component := make([]string, 0, 1)
		for {
			last := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			onStack[last] = false
			component = append(component, last)
			if last == name {
				break
			}
		}
		if len(component) > 1 {
			for _, member := range component {
				c.recursive[member] = true
			}
			c.recursiveComponents = append(c.recursiveComponents, component)
			return
		}
		if len(component) == 1 {
			member := component[0]
			if slices.Contains(adjacency[member], member) {
				c.recursive[member] = true
				c.recursiveComponents = append(c.recursiveComponents, component)
			}
		}
	}
	names := make([]string, 0, len(c.programs))
	for name := range c.programs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if _, found := indices[name]; !found {
			visit(name)
		}
	}
}

func (c *summaryVerificationContext) solve(functions []SummaryFunction) {
	seeds := make([]string, 0, len(functions))
	for _, function := range functions {
		seeds = append(seeds, c.functionKey(function.Name))
	}
	for len(seeds) > 0 {
		visited := c.solveDataflow(seeds)
		changed := c.promoteSummaryPosts(visited)
		seeds = seeds[:0]
		for _, name := range changed {
			seeds = append(seeds, c.reverseCalls[name]...)
		}
	}
}

func (c *summaryVerificationContext) solveDataflow(seeds []string) []SummaryFunction {
	queue := make([]string, 0, len(seeds))
	status := make(map[string]uint8, len(seeds))
	var functions []SummaryFunction
	enqueue := func(name string) {
		if status[name]&1 == 0 {
			queue = append(queue, name)
			status[name] |= 1
		}
	}
	for _, name := range seeds {
		enqueue(name)
	}
	for head := 0; head < len(queue); head++ {
		name := c.functionKey(queue[head])
		function := c.functionByName[name]
		if status[name]&2 == 0 {
			functions = append(functions, function)
		}
		status[name] = 2
		if c.metrics != nil {
			c.metrics.transfers++
		}
		current := c.states[name]
		flow := summaryDataflow(
			function, c.programs[name], c.states,
			c.nonReturning[name], c.compiled[name],
		)
		next := summaryStateFromFlow(current, flow, c.recursive[name])
		if !sameSummaryState(next, current) {
			c.states[name] = next
			for _, caller := range c.reverseCalls[name] {
				enqueue(caller)
			}
		}
	}
	return functions
}

func summaryStateFromFlow(current summaryState, flow summaryDataflowResult, recursive ...bool) summaryState {
	next := current
	next.effects, next.unknown, next.writes = flow.effects, flow.unknown, flow.writes
	next.mutations = mutation.WidenMutationTargets(current.mutations, flow.mutations, current.namePolicy)
	next.mayReturn, next.returnValue, next.returnKnown = flow.mayReturn, flow.returnValue, flow.returnKnown
	next.expression, next.dependencies = flow.expression, flow.dependencies
	next.globalDependencies, next.globalElementDependencies, next.pure = flow.globalDependencies, flow.globalElementDependencies, flow.pure
	next.refValues, next.refKnown = flow.refs, flow.refKnown
	next.refElements, next.refElementKnown = flow.refElements, flow.refElementKnown
	next.globalValues, next.globalKnown = flow.globals, flow.globalKnown
	next.characterCount, next.characterCountKnown = flow.characterCount, flow.characterCountKnown
	next.characterCountCertified = current.characterCountCertified && flow.characterCountKnown && flow.characterCount == current.characterCount
	next.resources, next.resourcesKnown = flow.resources, flow.resourcesKnown
	next.resourcesCertified = preservedSummaryResources(current, flow)
	isRecursive := len(recursive) > 0 && recursive[0]
	if current.returnWidened || isRecursive && current.returnKnown && (!flow.returnKnown || current.returnValue != flow.returnValue) {
		next.returnWidened = true
		next.returnKnown, next.returnValue = false, Unknown()
	}
	next.returnInvariant = current.returnInvariant && next.returnKnown && next.returnValue == current.returnValue
	if current.expressionWidened || isRecursive && summaryHasReturnExpression(current) && summaryReturnExpressionChanged(current, flow) {
		next.expressionWidened = true
		next.expression, next.dependencies = summaryExprRef{}, nil
		next.globalDependencies, next.globalElementDependencies = nil, nil
	}
	return next
}

func summaryHasReturnExpression(state summaryState) bool {
	return state.expression.valid() || len(state.dependencies) != 0 || len(state.globalDependencies) != 0 || len(state.globalElementDependencies) != 0
}

func summaryReturnExpressionChanged(current summaryState, flow summaryDataflowResult) bool {
	return !sameSourceExpr(current.expression, flow.expression) ||
		!sameDependencies(current.dependencies, flow.dependencies) ||
		!sameStringList(current.globalDependencies, flow.globalDependencies) ||
		!sameStringList(current.globalElementDependencies, flow.globalElementDependencies)
}

func sameSummaryState(left, right summaryState) bool {
	return left.profile == right.profile && left.debug == right.debug && left.effects == right.effects && left.unknown == right.unknown && left.writes == right.writes &&
		left.normalCompletion == right.normalCompletion &&
		mutation.SameCanonicalMutationTargets(left.mutations, right.mutations) && left.mayReturn == right.mayReturn &&
		left.returnKnown == right.returnKnown && left.returnInvariant == right.returnInvariant && left.returnValue == right.returnValue && left.returnWidened == right.returnWidened && left.expressionWidened == right.expressionWidened &&
		sameSourceExpr(left.expression, right.expression) &&
		sameDependencies(left.dependencies, right.dependencies) &&
		sameStringList(left.globalDependencies, right.globalDependencies) && left.pure == right.pure &&
		sameStringList(left.globalElementDependencies, right.globalElementDependencies) &&
		sameSummaryKnown(left.refKnown, right.refKnown) && sameSummaryValues(left.refValues, right.refValues) &&
		sameNestedSummaryKnown(left.refElementKnown, right.refElementKnown) &&
		sameNestedSummaryValues(left.refElements, right.refElements) &&
		sameStringSummaryKnown(left.globalKnown, right.globalKnown) &&
		sameStringSummaryValues(left.globalValues, right.globalValues) &&
		left.characterCount == right.characterCount &&
		left.characterCountKnown == right.characterCountKnown &&
		left.characterCountCertified == right.characterCountCertified &&
		sameStringSummaryValues(left.resources, right.resources) &&
		sameStringSummaryKnown(left.resourcesKnown, right.resourcesKnown) &&
		sameStringSummaryKnown(left.resourcesCertified, right.resourcesCertified)
}

func (c *summaryVerificationContext) certify(functions []SummaryFunction) map[string]SummaryVerification {
	verified := make(map[string]SummaryVerification, len(functions))
	for _, function := range functions {
		verified[c.functionKey(function.Name)] = c.certifyFunction(function)
	}
	return verified
}

// A guarded call that never returns can reach the caller only through
// the skipped path. The summary has no proof of that path's feasibility.
func (c *summaryVerificationContext) unresolvedGuardedExit(name string) bool {
	for _, target := range c.programs[name].guardedTargets {
		if !c.states[target].mayReturn {
			return true
		}
	}
	return false
}

func (c *summaryVerificationContext) certifyFunction(function SummaryFunction) SummaryVerification {
	name := c.functionKey(function.Name)
	state := c.states[name]
	revision := c.sourceRevision(function)
	policyBound := function.CFG.NamePolicy.Revision() == function.NamePolicy.Revision()
	sourceBound := policyBound && c.signatureFor(function)
	callsBound := c.callClaims[name] && !(state.mayReturn && c.unresolvedGuardedExit(name))
	semanticBound := sourceBound && callsBound && !c.programs[name].unsupported
	fields := certifiedSummaryFields(function, state, sourceBound, callsBound, semanticBound, c.expressions)
	var inferredReturn value2.Value
	if semanticBound && state.returnInvariant && state.returnKnown && state.returnValue.Constant() && !function.ClaimReturn.Tracked() {
		inferredReturn = state.returnValue
		fields |= SummaryReturnValue
	}
	terminalFailure := semanticBound && c.nameCounts[name] == 1 && terminalOutcome(function, nil, nil).Completion == expr.CompletionFailed
	if terminalFailure {
		state.mayReturn = false
		state.normalCompletion = false
		state.returnKnown = false
		inferredReturn = value2.Unknown()
		state.refValues, state.refKnown = nil, nil
		state.refElements, state.refElementKnown = nil, nil
		state.globalValues, state.globalKnown = nil, nil
		state.characterCountKnown, state.characterCountCertified = false, false
		state.resources, state.resourcesKnown, state.resourcesCertified = nil, nil, nil
		fields &^= SummaryReturnValue | SummaryReturnExpression | SummaryDependencies | SummaryPurity
		fields |= SummaryMayReturn
	}
	normalCompletion := !terminalFailure && sourceBound && callsBound && semanticBound && c.certifyNormalCompletion(name, map[string]bool{})
	if normalCompletion {
		state.normalCompletion = true
		fields |= SummaryNormalCompletion
	}
	if semanticBound && state.characterCountCertified && state.characterCountKnown && state.characterCount == function.ClaimCharacterCount {
		fields |= SummaryCharacterCountPost
	}
	resources := certifiedSummaryResources(function, state, semanticBound)
	if len(resources) != 0 {
		fields |= SummaryResourcePost
	}
	refs, refElements, globals := certifiedPostState(function, state, semanticBound)
	verification := SummaryVerification{
		InferredReturn: inferredReturn,
		Fields:         fields, Mutations: state.mutations,
		RefValues: refs, RefElements: refElements, Globals: globals,
		CallClaims:        callsBound,
		NormalCompletion:  normalCompletion,
		dependencies:      c.externalCapabilitiesFor(function),
		batchDependencies: c.batchDependencies,
		batchRoot:         name,
	}
	if fields&SummaryCharacterCountPost != 0 {
		verification.CharacterCountPost = CharacterCountPost{value: state.characterCount}
	}
	verification.Resources = resources
	verification.PostTokens = summaryPostTokens(
		function, state, refs, refElements, globals, fields&SummaryCharacterCountPost != 0, resources, revision,
	)
	if len(verification.PostTokens) != 0 {
		token := verification.PostTokens[0]
		verification.postContext = &summaryPostIndexContext{identity: token.identity, sourceHash: token.sourceHash, contextHash: token.contextHash, contextCatalog: token.contextCatalog, policy: token.policy.Revision(), syntax: token.syntax, profile: token.profile}
	}
	sourceFunction := c.sourceFunctionByName[name]
	sourcePure := sourceBound && summarySourceLiteralFormPure(sourceFunction, c.states, c.sourceFunctionByName, map[string]bool{})
	verification.Preservation = summaryPreservationToken(function, state, fields, sourceBound, callsBound, sourcePure, sourceFunction, c.programs[name], revision)
	const required = SummaryCallSafetyFields | SummaryReturnValue | SummaryPurity
	if c.nameCounts[c.functionKey(function.Name)] == 1 && fields&required == required {
		if value, ok := authenticateLiteralReturn(function); ok {
			verification.LiteralReturn = issueLiteralReturnGate(function, c.functionKey(function.Name), value, revision)
		}
	}
	if c.nameCounts[c.functionKey(function.Name)] == 1 && function.RequestParameterizedGate {
		verification.ParameterizedReturn = authenticateParameterizedReturn(c, function, revision)
	}
	if c.nameCounts[c.functionKey(function.Name)] == 1 && function.RequestBranchReturn {
		verification.BranchReturn = authenticateBranchReturn(function)
	}
	if c.nameCounts[c.functionKey(function.Name)] == 1 && function.RequestPureToken {
		verification.PureFunction = authenticatePureFunction(function, state, fields)
	}
	state.globalBindings = summaryPreservedFormalBindings(function, state, c.programs[name], verification)
	verification.Capability = issueSummaryCapability(function, state, verification, revision, c.programs[name], c.compiled[name], c.expressions)
	return verification
}

func (c *summaryVerificationContext) externalCapabilitiesFor(function SummaryFunction) map[string]*SummaryCapability {
	if len(c.external) == 0 {
		return nil
	}
	referenced := make(map[string]bool)
	for _, calls := range function.Calls {
		for _, call := range calls {
			name := c.functionKey(call.Target)
			if name == "" {
				continue
			}
			if _, local := c.functionByName[name]; !local {
				referenced[name] = true
			}
		}
	}
	for _, helper := range function.PureHelpers {
		if name := c.functionKey(helper.Name()); name != "" {
			referenced[name] = true
		}
	}
	dependencies := make(map[string]*SummaryCapability)
	for rawName, capability := range c.external {
		if referenced[c.functionKey(rawName)] {
			dependencies[rawName] = capability
		}
	}
	return dependencies
}

func certifiedSummaryFields(
	function SummaryFunction,
	state summaryState,
	sourceBound, callsBound, semanticBound bool,
	expressions *summaryExpressionCache,
) SummaryField {
	fields := certifiedControlFields(function, state, sourceBound, callsBound)
	if semanticBound {
		fields |= certifiedReturnFields(function, state, sourceBound, callsBound, expressions)
	}
	return fields
}

func certifiedControlFields(
	function SummaryFunction,
	state summaryState,
	sourceBound, callsBound bool,
) SummaryField {
	var fields SummaryField
	if callsBound && state.effects == function.ClaimEffects {
		fields |= SummaryEffects
	}
	if callsBound && state.unknown == function.ClaimUnknown {
		fields |= SummaryUnknownEffects
	}
	if callsBound && state.writes == function.ClaimWrites {
		fields |= SummaryWrites
	}
	if sourceBound && callsBound && mutation.SameClaimMutationTargets(state.mutations, function.ClaimMutations, function.NamePolicy) {
		fields |= SummaryMutationFootprint
	}
	if callsBound && state.mayReturn == function.ClaimMayReturn {
		fields |= SummaryMayReturn
	}
	return fields
}

func certifiedReturnFields(
	function SummaryFunction,
	state summaryState,
	sourceBound, callsBound bool,
	expressions *summaryExpressionCache,
) SummaryField {
	var result SummaryField
	if sourceBound && callsBound && state.returnKnown && state.returnValue == function.ClaimReturn {
		result |= SummaryReturnValue
	}
	claimExpression, expressionOK := expressions.parse(function.ClaimExpression)
	if sourceBound && callsBound && validParameterTargets(function.ParameterTargets, function.NamePolicy) && function.ClaimExpression != "" && expressionOK &&
		sameSourceExpr(state.expression, claimExpression) {
		result |= SummaryReturnExpression
	}
	if result&SummaryReturnExpression != 0 &&
		sameDependencies(state.dependencies, function.ClaimDependencies) &&
		sameStringList(state.globalDependencies, function.ClaimGlobalDependencies) &&
		sameStringList(state.globalElementDependencies, function.ClaimGlobalElementDependencies) {
		result |= SummaryDependencies
	}
	if sourceBound && callsBound && state.pure == function.ClaimPure {
		result |= SummaryPurity
	}
	return result
}

func certifiedPostState(
	function SummaryFunction,
	state summaryState,
	bound bool,
) (map[int]bool, map[int]map[string]bool, map[string]bool) {
	refs := map[int]bool{}
	refElements := map[int]map[string]bool{}
	globals := map[string]bool{}
	if !bound {
		return refs, refElements, globals
	}
	return certifiedRefValues(function, state),
		certifiedRefElementValues(function, state),
		certifiedGlobalValues(function, state)
}

func certifiedRefValues(function SummaryFunction, state summaryState) map[int]bool {
	refs := map[int]bool{}
	for index, value := range function.ClaimRefValues {
		if state.refKnown[index] && state.refValues[index] == value {
			refs[index] = true
		}
	}
	return refs
}

func certifiedRefElementValues(function SummaryFunction, state summaryState) map[int]map[string]bool {
	refElements := map[int]map[string]bool{}
	for index, values := range function.ClaimRefElements {
		for suffix, value := range values {
			if state.refElementKnown[index][suffix] && state.refElements[index][suffix] == value {
				if refElements[index] == nil {
					refElements[index] = map[string]bool{}
				}
				refElements[index][suffix] = true
			}
		}
	}
	return refElements
}

func certifiedGlobalValues(function SummaryFunction, state summaryState) map[string]bool {
	globals := map[string]bool{}
	for name, value := range function.ClaimGlobalValues {
		if state.globalKnown[name] && state.globalValues[name] == value {
			globals[name] = true
		}
	}
	return globals
}

func certifiedSummaryResources(function SummaryFunction, state summaryState, bound bool) map[string]bool {
	if !bound {
		return nil
	}
	resources := map[string]bool{}
	for name, value := range function.ClaimResources {
		if state.resourcesKnown[name] && state.resources[name] == value && summaryResourceValue(value) {
			resources[name] = true
		}
	}
	if len(resources) == 0 {
		return nil
	}
	return resources
}

func preservedSummaryResources(current summaryState, flow summaryDataflowResult) map[string]bool {
	if len(current.resourcesCertified) == 0 || len(flow.resources) == 0 {
		return nil
	}
	resources := map[string]bool{}
	for name := range current.resourcesCertified {
		if flow.resourcesKnown[name] && current.resources[name] == flow.resources[name] {
			resources[name] = true
		}
	}
	if len(resources) == 0 {
		return nil
	}
	return resources
}

const (
	summaryEffectEngine uint64 = 1 << iota
	summaryEffectCharacter
	summaryEffectMap
	summaryEffectXML
	summaryEffectDataTable
	summaryEffectGraphics
	summaryEffectSprite
	summaryEffectCallback
)

// Callback records an observed call boundary rather than an unknown resource family.
const summaryUnknownEffects = summaryEffectEngine | summaryEffectCharacter | summaryEffectMap |
	summaryEffectXML | summaryEffectDataTable | summaryEffectGraphics | summaryEffectSprite

const summaryUnknownMutableWrite uint8 = 1 | 2 | 4
const summaryUnknownAllWrites uint8 = summaryUnknownMutableWrite | 8

func summaryEffectMask(effect string) uint64 {
	var mask uint64
	for _, family := range strings.Split(effect, "+") {
		switch family {
		case "engine":
			mask |= summaryEffectEngine
		case "callback":
			mask |= summaryEffectCallback
		case "character":
			mask |= summaryEffectCharacter
		case "map":
			mask |= summaryEffectMap
		case "xml":
			mask |= summaryEffectXML
		case "datatable":
			mask |= summaryEffectDataTable
		case "graphics":
			mask |= summaryEffectGraphics
		case "sprite":
			mask |= summaryEffectSprite
		}
	}
	return mask
}

func summaryEngineVariable(name string) bool {
	if summarySystemEngineVariable(name) {
		return true
	}
	switch key(name) {
	case "RESULT", "RESULTS", "TARGET", "MASTER", "ASSI", "PLAYER", "CHARANUM", "LINECOUNT":
		return true
	default:
		return false
	}
}

type summaryCallKey struct {
	target         string
	optional, tail bool
}

const summaryArrayPrefix = "$ARRAY:"

func summaryDirectCallCommand(command string, profiles ...value2.EngineProfile) bool {
	execution := contracts.ExecutionFor(command)
	switch execution.Operation {
	case contracts.OpCall, contracts.OpJump:
		return true
	case contracts.OpTryCall:
		if !execution.TargetExpression {
			return true
		}
		if len(profiles) > 0 {
			_, available := verifierCommandContract(command, profiles[0], 1)
			return available
		}
		return false
	}
	return summaryFormCallCommand(command)
}

func summaryFormCallCommand(command string) bool {
	op := contracts.ExecutionFor(command).Operation
	return op == contracts.OpFormCall || op == contracts.OpFormJump || command == "TRYCCALLFORMF"
}

func verifySummarySignature(function SummaryFunction) bool {
	header := strings.TrimSpace(function.Header)
	if header == "" {
		return len(function.Parameters) == 0 && len(function.ParameterTargets) == 0 && len(function.RefParameters) == 0 && len(function.ParameterDefaults) == 0 && len(function.ParameterOptional) == 0
	}
	name, source, ok := summarySignatureHeader(header)
	definitionName, definitionOK := function.NamePolicy.NormalizeDefinition(policy2.NameFunctions, name)
	claimedDefinition, claimedOK := function.NamePolicy.NormalizeDefinition(policy2.NameFunctions, function.Name)
	if !ok || !definitionOK || !claimedOK || definitionName != claimedDefinition {
		return false
	}
	parameters := summarySignatureParameters(source, function.NamePolicy)
	targets := summarySignatureTargets(source, function.NamePolicy)
	claimedTargets := function.ParameterTargets
	if len(claimedTargets) == 0 {
		claimedTargets = summarySourceParameterTargets(function)
	}
	if !validParameterTargets(targets, function.NamePolicy) || !validParameterTargets(claimedTargets, function.NamePolicy) {
		return false
	}
	defaults, optional := summarySourceParameterContracts(function)
	return sameSignatureParameters(parameters, function.Parameters, function.NamePolicy) && sameParameterTargets(targets, claimedTargets, function.NamePolicy) && sameRefParameters(summarySignatureRefs(function), function.RefParameters) &&
		sameStringParameters(defaults, function.ParameterDefaults) && sameBoolParameters(optional, function.ParameterOptional)
}

func summarySignatureRefs(function SummaryFunction) []bool {
	parameters := summaryFunctionParameterTargets(function)
	refs := make([]bool, len(parameters))
	for _, declaration := range function.Declarations {
		addSummaryDeclarationRefs(refs, parameters, declaration, function.NamePolicy)
	}
	return refs
}
func addSummaryDeclarationRefs(refs []bool, parameters []string, declaration string, policies ...policy2.NamePolicy) {
	var policy policy2.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	command, rest := sourceCommand(strings.TrimSpace(declaration))
	if command != "#DIM" && command != "#DIMS" {
		return
	}
	fields := strings.Fields(rest)
	for i := 0; i+1 < len(fields); i++ {
		if key(fields[i]) == "REF" {
			name, _, _ := strings.Cut(fields[i+1], ",")
			if index := summaryParameterIndex(parameters, name, policy); index >= 0 {
				refs[index] = true
			}
		}
	}
}
func sameRefParameters(left, right []bool) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func withSummaryExpression(state summaryState, source string, expressions *summaryExpressionCache) summaryState {
	if expression, ok := expressions.parse(source); ok {
		state.expression = expression
	}
	return state
}

func setSummaryNonReturning(
	function SummaryFunction,
	calls map[int][]SummaryCall,
	states map[string]summaryState,
	nonReturning []bool,
	programs ...summaryProgram,
) {
	clear(nonReturning)
	var program summaryProgram
	hasProgram := len(programs) != 0
	if hasProgram {
		program = programs[0]
	}
	for at, calls := range calls {
		if at < 0 || at >= len(function.CFG.Nodes) {
			continue
		}
		if summaryFormattedNonReturningUnavailable(function, at) {
			continue
		}
		var must map[string]bool
		if hasProgram && at < len(program.operations) {
			must = summaryMustOperationCalls(
				program.operations[at], program.operationOperands(program.operations[at]), function, states,
			)
		}
		for _, call := range calls {
			if hasProgram && !must[call.Target] {
				continue
			}
			if callee, ok := states[call.Target]; ok && (!call.Optional || call.DefinitelyPresent) && !call.Tail && !callee.mayReturn {
				nonReturning[at] = true
			}
		}
	}
}

func summaryFormattedNonReturningUnavailable(function SummaryFunction, at int) bool {
	return sourceEvaluationUnavailable(function.CFG.Nodes, at, function.NamePolicy, function.SyntaxPolicy, function.Profile)
}

func summaryReturnCommand(command string) bool {
	op := contracts.ExecutionFor(command).Operation
	return op == contracts.OpReturn || op == contracts.OpReturnForm
}
func summaryTailMayReturn(calls []SummaryCall, states map[string]summaryState) bool {
	for _, call := range calls {
		if call.Tail {
			callee, ok := states[call.Target]
			if call.Optional && !call.DefinitelyPresent || !ok || callee.mayReturn {
				return true
			}
		}
	}
	return false
}

type summaryReturnAccumulator struct {
	value                     value2.Value
	known                     bool
	invalid                   bool
	expression                summaryExprRef
	dependencies              []uint64
	globalDependencies        []string
	globalElementDependencies []string
	count                     int
	expressionKnown           bool
	pure                      bool
}

func (a *summaryReturnAccumulator) join(value value2.Value) {
	if !value.Tracked() {
		a.invalidate()
		return
	}
	if a.invalid {
		return
	}
	if !a.known {
		a.value, a.known = value, true
		return
	}
	a.value = join(a.value, value)
	a.known = a.value.Tracked()
	if !a.known {
		a.invalidate()
	}
}

func (a *summaryReturnAccumulator) invalidate() {
	a.invalid = true
	a.known, a.value = false, Unknown()
}

func (a *summaryReturnAccumulator) implicit(stringReturn bool) {
	a.count++
	a.expressionKnown, a.pure = false, false
	if stringReturn {
		a.join(String(""))
	} else {
		a.join(Constant(0))
	}
}

func (a *summaryReturnAccumulator) consume(
	op summaryOperation,
	function SummaryFunction,
	states map[string]summaryState,
	environments ...map[string]value2.Value,
) {
	switch op.command {
	case "RETURNF":
		a.count++
		if !op.expression.valid() {
			a.invalidate()
			a.expressionKnown, a.pure = false, false
			return
		}
		parameters := summaryFunctionParameterTargets(function)
		var environment map[string]value2.Value
		if len(environments) != 0 {
			environment = environments[0]
		}
		value := evalSummaryResultIn(op.expression, parameters, nil, function.RefParameters, states, environment, function.Profile)
		if value.State == pksyntax.ConstantFault {
			a.invalidate()
			a.expressionKnown, a.pure = false, false
			return
		}
		if value.State == pksyntax.ConstantUnknown && op.expression.node().kind == sourceCall {
			name, ok := function.NamePolicy.Normalize(policy2.NameFunctions, op.expression.symbol())
			state, found := states[name]
			if ok && found && state.returnInvariant && state.returnKnown && state.profile == function.Profile {
				value = pksyntax.KnownConstant(state.returnValue)
			}
		}
		if value.State != pksyntax.ConstantKnown {
			a.invalidate()
		} else {
			a.join(value.Value)
		}
		pure, dependencies, globals, elements := summaryExpressionShape(
			op.expression, parameters, function.RefParameters,
			summaryGlobalDeclarationsForFunction(function), states, function.NamePolicy,
		)
		a.pure = a.pure && pure
		if a.count == 1 && pure {
			a.expression, a.dependencies = op.expression, dependencies
			a.globalDependencies, a.globalElementDependencies = globals, elements
		} else if !pure || !sameSourceExpr(a.expression, op.expression) ||
			!sameDependencies(a.dependencies, dependencies) ||
			!sameStringList(a.globalDependencies, globals) ||
			!sameStringList(a.globalElementDependencies, elements) {
			a.expressionKnown = false
		}
	case "RETURN", "RETURNFORM":
		a.implicit(function.StringReturn)
	default:
		if summaryImpureCommand(op.command) {
			a.pure = false
		}
	}
}

func (a summaryReturnAccumulator) result() (
	value2.Value, bool, summaryExprRef, []uint64, []string, []string, bool,
) {
	if a.count == 0 || !a.known || a.invalid {
		a.value, a.known = Unknown(), false
	}
	if !a.expressionKnown {
		a.expression, a.dependencies = summaryExprRef{}, nil
		a.globalDependencies, a.globalElementDependencies = nil, nil
	}
	return a.value, a.known, a.expression, a.dependencies,
		a.globalDependencies, a.globalElementDependencies, a.pure && a.count > 0
}

type summaryPostContext struct {
	function         SummaryFunction
	program          summaryProgram
	states           map[string]summaryState
	globals          map[string]bool
	locals           map[string]bool
	hasRef, detailed bool
}

func transferSummaryPostValue(at int, context summaryPostContext, value summaryPostValues) summaryPostValues {
	out := cloneSummaryPostValues(value)
	if at >= len(context.program.operations) {
		return out
	}
	op := context.program.operations[at]
	operands := context.program.operationOperands(op)
	if op.countWrite {
		delete(out.detailed.globals, "COUNT")
		delete(out.detailed.globals, summaryArrayPrefix+"COUNT:0")
		clear(out.refs)
		clear(out.detailed.refElements)
	}
	directAliasWrite, uncertainAliasWrite, callOnlyAliasWrite := summaryAliasedStorageWrite(at, op, context)
	if summaryKnownDirectSummaryCall(at, op, context) && summaryCallWritesAliasableStorage(at, context) {
		mutations, known := summaryCallMutationTargets(at, context)
		if known {
			invalidateSummaryAliasedMutations(&out, mutations)
		} else {
			clearSummaryAliasedValues(&out)
		}
	}
	if uncertainAliasWrite {
		if callOnlyAliasWrite {
			mutations, known := summaryCallMutationTargets(at, context)
			if known {
				invalidateSummaryAliasedMutations(&out, mutations)
			} else {
				clearSummaryAliasedValues(&out)
			}
		} else {
			clearSummaryAliasedValues(&out)
		}
	}
	transferSummaryResources(at, op, context.program, context.states, &out)
	transferSummaryCharacterCount(at, op, context.program, context.function, context.states, &out)
	if context.hasRef {
		transferSummaryRefOperation(op, context.program.operationMutations(op), summaryFunctionParameterTargets(context.function), context.function.RefParameters, out.refs, context.states, context.function.NamePolicy)
		transferSummaryRefOperationCalls(op, operands, context.function, context.states, out.refs)
	}
	if context.detailed {
		transferSummaryDetailedOperationCallsFromSource(
			at, op, operands, context.program, context.function, context.globals, &out.detailed, context.states,
		)
		transferSummaryDetailedOperation(op, operands, context.function, context.globals, &out.detailed, context.states)
	}
	transferSummaryLocalValues(at, op, context, &out)
	if directAliasWrite {
		invalidateSummaryAssignmentAliases(op.assignment.target, context, &out)
	}
	return out
}

func summaryPostExitValues(function SummaryFunction, values []summaryPostValues, known []bool) (summaryPostValues, bool) {
	var result summaryPostValues
	found := false
	join := func(value summaryPostValues, reachable bool) {
		if !reachable {
			return
		}
		if !found {
			result, found = cloneSummaryPostValues(value), true
			return
		}
		result = intersectSummaryPostValues(result, value)
	}
	for at, raw := range function.CFG.Nodes {
		if summaryReturnCommand(graph.AuthenticateNode(raw, function.NamePolicy).Command) {
			join(values[at], known[at])
		}
	}
	exit := len(function.CFG.Nodes)
	if exit < len(values) {
		join(values[exit], known[exit])
	}
	return result, found
}
func summaryPostResult(result summaryPostValues, reachable []bool) summaryDataflowResult {
	refs := map[int]bool{}
	for index := range result.refs {
		refs[index] = true
	}
	elements := map[int]map[string]bool{}
	for index, values := range result.detailed.refElements {
		elements[index] = map[string]bool{}
		for suffix := range values {
			elements[index][suffix] = true
		}
	}
	globals := map[string]bool{}
	for name := range result.detailed.globals {
		globals[name] = true
	}
	resources := summaryResourceKnown(result.resources)
	return summaryDataflowResult{reachable: reachable, refs: result.refs, refKnown: refs, refElements: result.detailed.refElements, refElementKnown: elements, globals: result.detailed.globals, globalKnown: globals, characterCount: result.characterCount, characterCountKnown: result.characterCountKnown, resources: result.resources, resourcesKnown: resources}
}

func cloneSummaryPostValues(source summaryPostValues) summaryPostValues {
	return summaryPostValues{
		locals:              cloneStringSummaryValues(source.locals),
		refs:                cloneSummaryValues(source.refs),
		characterCount:      source.characterCount,
		characterCountKnown: source.characterCountKnown,
		resources:           cloneSparseSummaryResources(source.resources),
		detailed: summaryDetailedValues{
			refElements: cloneNestedSummaryValues(source.detailed.refElements),
			globals:     cloneStringSummaryValues(source.detailed.globals),
		},
	}
}

func intersectSummaryPostValues(left, right summaryPostValues) summaryPostValues {
	out := summaryPostValues{
		locals:   joinSummaryLocalValues(left.locals, right.locals),
		refs:     intersectSummaryValues(left.refs, right.refs),
		detailed: intersectDetailedValues(left.detailed, right.detailed),
	}
	if left.characterCountKnown && right.characterCountKnown && left.characterCount == right.characterCount {
		out.characterCount, out.characterCountKnown = left.characterCount, true
	}
	out.resources = intersectSummaryResources(left.resources, right.resources)
	return out
}

func sameSummaryPostValues(left, right summaryPostValues) bool {
	return sameStringSummaryValues(left.locals, right.locals) &&
		sameSummaryValues(left.refs, right.refs) &&
		sameNestedSummaryValues(left.detailed.refElements, right.detailed.refElements) &&
		sameStringSummaryValues(left.detailed.globals, right.detailed.globals) &&
		left.characterCount == right.characterCount && left.characterCountKnown == right.characterCountKnown &&
		sameStringSummaryValues(left.resources, right.resources)
}

func joinSummaryLocalValues(left, right map[string]value2.Value) map[string]value2.Value {
	var joined map[string]value2.Value
	for name, value := range left {
		other, ok := right[name]
		if !ok {
			continue
		}
		value = join(value, other)
		if !value.Tracked() {
			continue
		}
		if joined == nil {
			joined = make(map[string]value2.Value, min(len(left), len(right)))
		}
		joined[name] = value
	}
	return joined
}

func transferSummaryRefOperation(
	op summaryOperation,
	mutations []uint64,
	parameters []string,
	refs []bool,
	environment map[int]value2.Value,
	states map[string]summaryState,
	policies ...policy2.NamePolicy,
) {
	var policy policy2.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if !op.assignment.valid || op.assignment.operator != "" && op.assignment.operator != "=" && op.assignment.operator != "'=" {
		for word, wordBits := range mutations {
			for wordBits != 0 {
				bit := wordBits & -wordBits
				index := word*64 + bits.TrailingZeros64(wordBits)
				delete(environment, index)
				wordBits ^= bit
			}
		}
		return
	}
	target := op.assignment.target
	if !target.valid() || target.node().kind != sourceIdentifier {
		return
	}
	index := summaryParameterIndex(parameters, target.symbol(), policy)
	if index < 0 || index >= len(refs) || !refs[index] {
		return
	}
	if op.assignment.rawString {
		delete(environment, index)
		return
	}
	value, ok := evalSummaryPostExpression(op.assignment.value, parameters, environment, states, policy)
	if !ok || !value.Tracked() {
		delete(environment, index)
		return
	}
	environment[index] = value
}

func transferSummaryRefOperationCalls(
	op summaryOperation,
	operands []summaryExprRef,
	function SummaryFunction,
	states map[string]summaryState,
	environment map[int]value2.Value,
) {
	command := key(op.command)
	if summaryFormCallCommand(command) && !summaryKnownMandatoryFormCall(op, function, states) {
		clear(environment)
		return
	}
	if !summaryMandatoryDirectCall(command) && !summaryFormCallCommand(command) || len(operands) < 2 {
		return
	}
	callee, ok := states[keyWithPolicy(op.target, function.NamePolicy, policy2.NameFunctions)]
	if !ok {
		invalidateUnknownSummaryActuals(operands[1:], function, environment)
		return
	}
	for formal, isRef := range callee.refParameters {
		if isRef {
			transferSummaryRefCall(formal, callee, operands, function, environment)
		}
	}
}

func transferSummaryRefCall(formal int, callee summaryState, operands []summaryExprRef, function SummaryFunction, environment map[int]value2.Value) {
	actual := formal + 1
	if actual >= len(operands) {
		return
	}
	expression := operands[actual]
	if !expression.valid() || expression.node().kind != sourceIdentifier {
		return
	}
	index := summaryParameterIndex(summaryFunctionParameterTargets(function), expression.symbol(), function.NamePolicy)
	if index < 0 || index >= len(function.RefParameters) || !function.RefParameters[index] {
		return
	}
	if value, ok := callee.refValues[formal]; ok && callee.refKnown[formal] {
		environment[index] = value
	} else {
		delete(environment, index)
	}
}

func invalidateUnknownSummaryActuals(
	actuals []summaryExprRef,
	function SummaryFunction,
	environment map[int]value2.Value,
) {
	for _, expression := range actuals {
		if !expression.valid() || expression.node().kind != sourceIdentifier {
			continue
		}
		index := summaryParameterIndex(summaryFunctionParameterTargets(function), expression.symbol(), function.NamePolicy)
		if index >= 0 && index < len(function.RefParameters) && function.RefParameters[index] {
			delete(environment, index)
		}
	}
}

func evalSummaryPostExpression(expression summaryExprRef, parameters []string, environment map[int]value2.Value, states map[string]summaryState, policies ...policy2.NamePolicy) (value2.Value, bool) {
	var policy policy2.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if expression.valid() && expression.node().kind == sourceIdentifier {
		value, ok := environment[summaryParameterIndex(parameters, expression.symbol(), policy)]
		return value, ok
	}
	return evalSummaryExpression(expression, parameters, states)
}

func summaryParameterIndex(parameters []string, name string, policies ...policy2.NamePolicy) int {
	var policy policy2.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	want := normalizeParameterTargetWithPolicy(name, policy)
	if want == "" {
		return -1
	}
	for i, parameter := range parameters {
		target := normalizeParameterTargetWithPolicy(parameter, policy)
		if target == want || !strings.Contains(target, ":") && target+":0" == want {
			return i
		}
	}
	return -1
}

func normalizeParameterTargetWithPolicy(value string, policy policy2.NamePolicy) string {
	if !policy.Configured {
		return normalizeParameterTarget(value)
	}
	value, _, _ = strings.Cut(strings.TrimSpace(value), "=")
	base, suffix, hasSuffix := strings.Cut(strings.TrimSpace(value), ":")
	base = strings.TrimSpace(base)
	if base == "" || strings.ContainsAny(base, " \t+-*/%()[]") {
		return ""
	}
	base, ok := policy.Normalize(policy2.NameVariables, base)
	if !ok {
		if policy.Configured {
			return ""
		}
		base = key(base)
	}
	if !hasSuffix {
		suffix = "0"
	} else {
		index, err := strconv.Atoi(strings.TrimSpace(suffix))
		if err != nil || index < 0 {
			return ""
		}
		suffix = strconv.Itoa(index)
	}
	return base + ":" + suffix
}

func cloneSummaryValues(source map[int]value2.Value) map[int]value2.Value {
	out := make(map[int]value2.Value, len(source))
	for index, value := range source {
		out[index] = value
	}
	return out
}

func cloneSummaryDimensions(source [][]int) [][]int {
	if len(source) == 0 {
		return nil
	}
	out := make([][]int, len(source))
	for index, dimensions := range source {
		out[index] = append([]int(nil), dimensions...)
	}
	return out
}
