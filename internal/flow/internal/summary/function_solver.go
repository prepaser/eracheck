package summary

import (
	graph2 "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	mutation2 "github.com/prepaser/eracheck/internal/proofkernel/mutation"

	gate "github.com/prepaser/eracheck/internal/proofkernel/summary/gate"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"crypto/sha256"
	"fmt"
	"strings"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	proofloop "github.com/prepaser/eracheck/internal/proofkernel/loop"

	proofcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/stagemetrics"
)

const summaryArrayFactPrefix = "$ARRAY:"

type functionSummarySCCSolver struct {
	progress            *summaryProgress
	postCaches          map[string]*summaryPostCacheEntry
	postCacheDisabled   bool
	config              *functionSummaryPlanConfig
	bodies              map[string]flowir.Body
	contexts            map[string]summaryContext
	globals             map[string]flowir.GlobalDecl
	summaries           map[string]flowcall.Summary
	graph               map[string][]flowcall.SummaryInvocation
	invocations         map[flowir.Location][]flowcall.SummaryInvocation
	available           map[string]bool
	closedWorld         bool
	candidates          map[string]*functionSummaryCandidate
	gateRequests        map[string]bool
	pureTokenRequests   map[string]bool
	branchRequests      map[string]bool
	capabilityRequests  map[string]bool
	returnEnv           flowvalue.Env
	scratch             flowcfg.FunctionPlanScratch
	catalog             proofsource.CharacterCatalog
	metrics             *flowreport.Metrics
	stageTimer          *stagemetrics.Collector
	effectCache         summaryEffectCache
	returnRegionPlans   *map[string]*flowproof.ReturnRegionPlan
	returnRegionGates   *map[string]proofloop.ReturnRegionsGate
	namePolicy          pkpolicy.NamePolicy
	syntaxPolicy        pkpolicy.SyntaxPolicy
	verificationContext *graph2.Context
	nonReturningTargets map[string]bool
}

type functionSummaryCandidate struct {
	literalValue      flowvalue.Value
	returnValue       flowvalue.Value
	canonicalReturn   flowvalue.Value
	refValues         map[int]flowvalue.Value
	refUnknown        map[int]bool
	refElementValues  map[int]map[string]flowvalue.Value
	refElementUnknown map[int]map[string]bool
	globalValues      map[string]flowvalue.Value
	globalUnknown     map[string]bool
	resourceValues    map[string]flowvalue.Value
	resourceUnknown   map[string]bool
	hasLiteral        bool
	hasReturn         bool
	literalPure       bool
	parameterPure     bool
	unsafe            bool
	nonReturning      bool
}

type functionSummarySolverInput struct {
	config              *functionSummaryPlanConfig
	bodies              map[string]flowir.Body
	contexts            map[string]summaryContext
	globals             map[string]flowir.GlobalDecl
	summaries           map[string]flowcall.Summary
	graph               map[string][]flowcall.SummaryInvocation
	invocations         map[flowir.Location][]flowcall.SummaryInvocation
	available           map[string]bool
	closedWorld         bool
	catalog             proofsource.CharacterCatalog
	metrics             *flowreport.Metrics
	stageTimer          *stagemetrics.Collector
	capabilityTargets   map[string]bool
	returnRegionPlans   *map[string]*flowproof.ReturnRegionPlan
	returnRegionGates   *map[string]proofloop.ReturnRegionsGate
	namePolicy          pkpolicy.NamePolicy
	syntaxPolicy        pkpolicy.SyntaxPolicy
	verificationContext *graph2.Context
}

func newFunctionSummarySCCSolver(input functionSummarySolverInput) *functionSummarySCCSolver {
	gateRequests := requestedParameterizedGates(input.contexts, input.namePolicy)
	returnEnv := flowvalue.Env{}
	if input.config != nil {
		floweval.AddAbstractEngineFact(returnEnv, input.config.engine)
	}
	return &functionSummarySCCSolver{
		config: input.config, bodies: input.bodies, contexts: input.contexts,
		globals: input.globals, summaries: input.summaries, graph: input.graph,
		invocations: input.invocations, available: input.available,
		closedWorld:         input.closedWorld,
		candidates:          make(map[string]*functionSummaryCandidate, len(input.summaries)),
		gateRequests:        gateRequests,
		pureTokenRequests:   requestedPureHelpers(input.graph, gateRequests),
		branchRequests:      input.capabilityTargets,
		capabilityRequests:  requestedSummaryCapabilities(input.graph, input.summaries, input.capabilityTargets),
		returnEnv:           returnEnv,
		catalog:             input.catalog,
		metrics:             input.metrics,
		stageTimer:          input.stageTimer,
		effectCache:         newSummaryEffectCache(input.summaries),
		returnRegionPlans:   input.returnRegionPlans,
		returnRegionGates:   input.returnRegionGates,
		namePolicy:          input.namePolicy,
		syntaxPolicy:        input.syntaxPolicy,
		verificationContext: input.verificationContext,
		nonReturningTargets: flowproof.ProvenNonReturningTargets(input.summaries, input.namePolicy),
	}
}

func requestedSummaryCapabilities(
	graph map[string][]flowcall.SummaryInvocation,
	summaries map[string]flowcall.Summary,
	expressionTargets map[string]bool,
) map[string]bool {
	requested := map[string]bool{}
	for name := range expressionTargets {
		if _, ok := summaries[name]; ok {
			requested[name] = true
		}
	}
	for owner, calls := range graph {
		for _, call := range calls {
			if call.Target != owner {
				if _, exists := summaries[call.Target]; exists {
					requested[call.Target] = true
				}
			}
		}
	}
	return requested
}

func requestedParameterizedGates(contexts map[string]summaryContext, policies ...pkpolicy.NamePolicy) map[string]bool {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	requested := map[string]bool{}
	for name, context := range contexts {
		if potentialParameterizedGate(context.function, policy) {
			requested[name] = true
		}
	}
	return requested
}

func requestedPureHelpers(graph map[string][]flowcall.SummaryInvocation, gates map[string]bool) map[string]bool {
	if len(gates) == 0 {
		return nil
	}
	requested := map[string]bool{}
	for owner, invocations := range graph {
		if !gates[owner] {
			continue
		}
		for _, invocation := range invocations {
			if invocation.Target != "" {
				requested[invocation.Target] = true
			}
		}
	}
	return requested
}

func potentialParameterizedGate(function flowir.Function, policies ...pkpolicy.NamePolicy) bool {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	if !function.Expression || function.StringReturn || !function.Definite || function.Ambiguous || function.Duplicate ||
		len(function.ParamNames) != 1 || flowir.StateName(policy, pkpolicy.NameVariables, function.ParamNames[0]) != "ARG" ||
		len(function.ParamRefs) != 1 || function.ParamRefs[0] || len(function.ParamStrings) != 1 || function.ParamStrings[0] ||
		len(function.ParamTypeKnown) != 1 || !function.ParamTypeKnown[0] || len(function.ParamDefaults) != 1 {
		return false
	}
	defaultValue, ok := flowir.EvalConstExpr(function.ParamDefaults[0], nil)
	return ok && defaultValue != 0
}

func (s *functionSummarySCCSolver) PureHelpersForOwner(owner string, plan functionSemanticPlan) []gate.PureFunctionToken {
	if !s.gateRequests[owner] {
		return nil
	}
	seen := map[string]bool{}
	var helpers []gate.PureFunctionToken
	for _, target := range plan.returnPlan.AllCalls {
		if seen[target] {
			continue
		}
		seen[target] = true
		if token := s.summaries[target].PureFunction; token.Name() != "" {
			helpers = append(helpers, token)
		}
	}
	return helpers
}

func (s *functionSummarySCCSolver) Solve(components [][]string) {
	for name, context := range s.contexts {
		if context.function.Expression {
			s.returnEnv[flowvalue.AbstractUserFunctionPrefix+name] = flowvalue.Constant(1)
		}
	}
	for name, summary := range s.summaries {
		if summary.ReturnValue.Tracked() {
			s.returnEnv["$FUNC:"+name] = summary.ReturnValue
		}
	}
	for _, component := range components {
		s.InitializeComponentCandidates(component)
		s.SolveComponent(component)
	}
}

func (s *functionSummarySCCSolver) InitializeComponentCandidates(component []string) {
	for _, name := range component {
		summary := s.summaries[name]
		refValues := cloneIntValues(summary.RefValues)
		if refValues == nil {
			refValues = map[int]flowvalue.Value{}
		}
		refElementValues := cloneNestedValues(summary.RefElementValues)
		if refElementValues == nil {
			refElementValues = map[int]map[string]flowvalue.Value{}
		}
		globalValues := cloneValueMap(summary.GlobalValues)
		if globalValues == nil {
			globalValues = map[string]flowvalue.Value{}
		}
		resourceValues := cloneValueMap(summary.ResourceValues)
		var resourceUnknown map[string]bool
		if len(resourceValues) != 0 {
			resourceUnknown = map[string]bool{}
		}
		s.candidates[name] = &functionSummaryCandidate{
			refValues: refValues, refUnknown: map[int]bool{},
			refElementValues: refElementValues, refElementUnknown: map[int]map[string]bool{},
			globalValues: globalValues, globalUnknown: map[string]bool{},
			resourceValues: resourceValues, resourceUnknown: resourceUnknown,
		}
	}
}

func (s *functionSummarySCCSolver) SolveComponent(component []string) {
	s.progress = newSummaryProgress(s.stageTimer, component)
	s.postCaches = nil
	defer func() {
		s.progress.Finish()
		s.progress = nil
		s.postCaches = nil
		if s.metrics != nil {
			s.metrics.FinishSummaryCostComponent()
		}
	}()
	if s.metrics != nil {
		s.metrics.BeginSummaryCostComponent(component)
	}
	inComponent := make(map[string]bool, len(component))
	for _, name := range component {
		inComponent[name] = true
	}
	finishBuild := s.BeginSummaryBuild()
	plans := s.BuildComponentPlans(component)
	finishBuild()
	if s.metrics != nil {
		for name, plan := range plans {
			plan.costCallBearing = len(s.graph[name]) != 0 || len(plan.returnPlan.AllCalls) != 0 || !callFreeSummaryPlan(plan, s.invocations)
			plans[name] = plan
			s.metrics.RecordSummaryCostFunction(len(plan.flow.Nodes), plan.costCallBearing)
		}
	}
	s.PreparePostCaches(component, plans)
	s.progress.Phase("summary-solve")
	callers := s.ComponentCallers(component, plans, inComponent)
	s.SolveComponentFixedPoint(component, plans, callers)
	s.FinishComponent(component)
	s.progress.Phase("kernel-summary-certify")
	s.CertifyComponent(component, plans)
}

func (s *functionSummarySCCSolver) BuildComponentPlans(
	component []string,
) map[string]functionSemanticPlan {
	plans := make(map[string]functionSemanticPlan, len(component))
	build := functionPlanBuildOptions{
		invocations:  s.invocations,
		available:    s.available,
		nonReturning: s.nonReturningTargets,
		engine:       s.config.engine,
		closedWorld:  s.closedWorld,
		scratch:      &s.scratch,
	}
	for _, name := range component {
		body := s.bodies[name]
		s.progress.BeginFunction(name, body.End-body.Declaration)
		candidate := structuredReturnCandidate(body)
		if returns, ok := s.config.returns[name]; ok {
			plan := buildFunctionSemanticPlanWithReturnsIn(
				body, candidate, returns, s.contexts[name], build,
			)
			plan.direct = s.config.direct[name]
			plans[name] = plan
		} else {
			plans[name] = buildSolverFunctionSemanticPlanIn(
				body, candidate, s.contexts[name], solverFunctionPlanOptions{
					build: build, engine: s.config.engine, globals: s.globals,
				},
			)
			s.config.returns[name] = plans[name].returnPlan
			s.config.direct[name] = plans[name].direct
		}
		preparedPlan := plans[name]
		prepareSummaryEffectInvocationIndexes(&preparedPlan, s.graph[name])
		plans[name] = preparedPlan
		s.progress.Visit(name, len(plans[name].flow.Nodes), 0, false)
		summary := s.summaries[name]
		mergeDirectFunctionSummary(&summary, plans[name].direct)
		s.summaries[name] = summary
		// Direct effects are rebuilt from the current plan. Bump even when
		// the compact surface has the same shape: a reset/replacement can
		// swap an equal-sized global or REF target.
		s.effectCache.Bump(name)
		for index, value := range summary.RefValues {
			s.candidates[name].refValues[index] = value
		}
		if s.branchRequests[name] {
			summary.BranchPlan = buildBranchReturnPlan(plans[name], s.contexts[name].function, s.namePolicy)
			s.summaries[name] = summary
		}
		if s.returnRegionPlans != nil && s.returnRegionGates != nil {
			if previous, requested := (*s.returnRegionPlans)[flowir.StateName(s.namePolicy, pkpolicy.NameFunctions, name)]; requested {
				plan := buildReturnRegionsPlan(plans[name], s.contexts[name].function)
				if plan != nil && previous != nil {
					plan.Identity = previous.Identity
				}
				(*s.returnRegionPlans)[flowir.StateName(s.namePolicy, pkpolicy.NameFunctions, name)] = plan
			}
		}
		s.candidates[name].nonReturning = true
		s.candidates[name].unsafe = plans[name].returnPlan.DirectUnsafe
	}
	return plans
}

func (s *functionSummarySCCSolver) ComponentCallers(
	component []string,
	plans map[string]functionSemanticPlan,
	inComponent map[string]bool,
) map[string][]string {
	callers := make(map[string][]string, len(component))
	for _, owner := range component {
		for _, callee := range plans[owner].returnPlan.AllCalls {
			if inComponent[callee] {
				callers[callee] = append(callers[callee], owner)
			}
		}
		for _, invocation := range s.graph[owner] {
			if inComponent[invocation.Target] {
				callers[invocation.Target] = append(callers[invocation.Target], owner)
			}
		}
	}
	return callers
}

func (s *functionSummarySCCSolver) ComponentNonReturning(name string) bool {
	candidate := s.candidates[name]
	if candidate != nil {
		return candidate.nonReturning
	}
	return s.summaries[name].ReturnState == flowcall.FunctionReturnNever
}

func (s *functionSummarySCCSolver) SolveComponentFixedPoint(
	component []string,
	plans map[string]functionSemanticPlan,
	callers map[string][]string,
) {
	work := newSummaryComponentWorklist(component)
	observed := make(map[string]functionPostValues, len(component))
	for {
		clear(observed)
		s.DrainComponentWorklist(work, plans, callers, observed)
		if !s.FinalizeComponentPass(component, callers, observed, work) {
			return
		}
	}
}

type summaryComponentWorklist struct {
	queue  []string
	queued map[string]bool
}

func newSummaryComponentWorklist(component []string) *summaryComponentWorklist {
	work := &summaryComponentWorklist{
		queue:  append([]string(nil), component...),
		queued: make(map[string]bool, len(component)),
	}
	for _, name := range component {
		work.queued[name] = true
	}
	return work
}

func (w *summaryComponentWorklist) Enqueue(name string) {
	if !w.queued[name] {
		w.queue = append(w.queue, name)
		w.queued[name] = true
	}
}

func (w *summaryComponentWorklist) EnqueueChanged(owner string, callers []string) {
	w.Enqueue(owner)
	for _, caller := range callers {
		w.Enqueue(caller)
	}
}

func (s *functionSummarySCCSolver) DrainComponentWorklist(
	work *summaryComponentWorklist,
	plans map[string]functionSemanticPlan,
	callers map[string][]string,
	observed map[string]functionPostValues,
) {
	for len(work.queue) > 0 {
		owner := work.queue[0]
		work.queue = work.queue[1:]
		work.queued[owner] = false
		s.progress.BeginFunction(owner, len(plans[owner].flow.Nodes))
		post, changed := s.TransferSummaryPlan(owner, plans[owner], s.ComponentNonReturning)
		s.progress.Visit(owner, 0, changed, true)
		observed[owner] = post
		if changed != 0 {
			work.EnqueueChanged(owner, callers[owner])
		}
	}
}

func (s *functionSummarySCCSolver) FinalizeComponentPass(
	component []string,
	callers map[string][]string,
	observed map[string]functionPostValues,
	work *summaryComponentWorklist,
) bool {
	changed := false
	for _, owner := range component {
		post, transferred := observed[owner]
		if !transferred {
			continue
		}
		if s.FinalizeMissingPostValues(owner, post) {
			changed = true
			work.EnqueueChanged(owner, callers[owner])
		}
	}
	return changed
}

func (s *functionSummarySCCSolver) FinishComponent(component []string) {
	for _, name := range component {
		summary := s.summaries[name]
		if s.candidates[name].nonReturning {
			summary.ReturnState, summary.MayReturn = flowcall.FunctionReturnNever, false
		} else {
			summary.ReturnState, summary.MayReturn = flowcall.FunctionReturnMay, true
		}
		s.summaries[name] = summary
		s.summaries[name] = assignReturnCandidate(
			s.config.functions[name], s.candidates[name].unsafe,
			s.globals, s.summaries[name], s.candidates[name], s.namePolicy,
		)
	}
}

type summaryChangeMask uint8

const (
	summaryEffectsChanged summaryChangeMask = 1 << iota
	summaryReturnChanged
	summaryPurityChanged
	summaryPostStateChanged
)

func mergeDirectFunctionSummary(target *flowcall.Summary, direct flowcall.Summary) {
	target.Effects |= direct.Effects
	target.UnknownEffects |= direct.UnknownEffects
	target.UnknownWrites |= direct.UnknownWrites
	target.TargetWrite = target.TargetWrite || direct.TargetWrite
	mergeStringSummarySet(&target.Globals, direct.Globals)
	mergeStringSummarySet(&target.GlobalElements, direct.GlobalElements)
	mergeIntSummarySet(&target.RefParams, direct.RefParams)
	mergeIntSummarySet(&target.RefWhole, direct.RefWhole)
	if target.RefElements == nil && len(direct.RefElements) != 0 {
		target.RefElements = map[int]map[string]bool{}
	}
	for index, elements := range direct.RefElements {
		values := target.RefElements[index]
		if values == nil {
			values = map[string]bool{}
			target.RefElements[index] = values
		}
		for suffix := range elements {
			values[suffix] = true
		}
	}
	if target.RefValues == nil && len(direct.RefValues) != 0 {
		target.RefValues = map[int]flowvalue.Value{}
	}
	for index, value := range direct.RefValues {
		target.RefValues[index] = value
	}
}

func mergeStringSummarySet(target *map[string]bool, source map[string]bool) {
	if *target == nil && len(source) != 0 {
		*target = map[string]bool{}
	}
	for name := range source {
		(*target)[name] = true
	}
}

func mergeIntSummarySet(target *map[int]bool, source map[int]bool) {
	if *target == nil && len(source) != 0 {
		*target = map[int]bool{}
	}
	for index := range source {
		(*target)[index] = true
	}
}

func (s *functionSummarySCCSolver) TransferSummaryPlan(
	owner string,
	plan functionSemanticPlan,
	nonReturning func(string) bool,
) (functionPostValues, summaryChangeMask) {
	timing := s.metrics.BeginSummaryCostTiming(owner, len(plan.flow.Nodes), plan.costCallBearing)
	if s.metrics != nil {
		s.metrics.SummaryTransfers++
		s.metrics.RecordSummaryCostTransfer(len(plan.flow.Nodes), plan.costCallBearing)
	}
	changed := s.MergePlanEffects(owner, plan)
	if timing.Enabled {
		timing.FinishEffects()
	}
	state := s.candidates[owner]
	execution := s.PlanExecution(state, nonReturning)
	execution.locals = s.contexts[owner].locals
	if timing.Enabled {
		execution.costTiming = &timing
	}
	if entry := s.postCaches[owner]; entry != nil {
		execution.postCache = entry.ForGeneration(s.effectCache.generation[owner])
	}
	if s.metrics != nil {
		if execution.postCache != nil && execution.postCache.ready {
			s.metrics.SummaryPostCacheHits++
		} else {
			s.metrics.SummaryPostPropagations++
			s.metrics.RecordSummaryCostPostPropagation(len(plan.flow.Nodes), plan.costCallBearing)
		}
	}
	result := executeFunctionSemanticPlan(
		plan, s.contexts[owner], execution,
	)
	if timing.Enabled {
		timing.Finish()
	}
	summary := s.summaries[owner]
	if result.characterCount.Tracked() {
		if !flowvalue.SameProofValue(flowcall.SummaryCharacterCountValue(summary), result.characterCount) {
			flowcall.SummarySetCharacterCount(&summary, result.characterCount)
			changed |= summaryEffectsChanged
		}
	} else if summary.CharacterCount != nil {
		summary.CharacterCount = nil
		changed |= summaryEffectsChanged
	}
	s.summaries[owner] = summary
	changed |= s.ApplySemanticResult(owner, state, result)
	if s.MergePostValues(owner, result.post) {
		changed |= summaryPostStateChanged
	}
	return result.post, changed
}

func (s *functionSummarySCCSolver) CandidatePure(parameter bool, callee string) bool {
	candidate := s.candidates[callee]
	if candidate == nil {
		return s.summaries[callee].ReturnPure
	}
	if parameter {
		return candidate.parameterPure
	}
	return candidate.literalPure
}

func (s *functionSummarySCCSolver) ApplySemanticResult(
	owner string,
	state *functionSummaryCandidate,
	result functionSemanticResult,
) summaryChangeMask {
	var changed summaryChangeMask
	if s.candidates[owner].nonReturning && result.mayReturn {
		s.candidates[owner].nonReturning = false
		changed |= summaryReturnChanged
	}
	if state.parameterPure != result.returns.parameterPure || state.literalPure != result.returns.literalPure {
		changed |= summaryPurityChanged
	}
	if state.literalValue != result.returns.literalValue || state.returnValue != result.returns.returnValue ||
		state.canonicalReturn != result.returns.canonicalReturn || state.hasLiteral != result.returns.hasLiteral ||
		state.hasReturn != result.returns.hasReturn {
		changed |= summaryReturnChanged
	}
	state.literalValue, state.returnValue = result.returns.literalValue, result.returns.returnValue
	state.canonicalReturn = result.returns.canonicalReturn
	state.hasLiteral, state.hasReturn = result.returns.hasLiteral, result.returns.hasReturn
	state.literalPure, state.parameterPure = result.returns.literalPure, result.returns.parameterPure
	returnFact := "$FUNC:" + owner
	previous, hadPrevious := s.returnEnv[returnFact]
	if state.hasReturn && state.returnValue.Tracked() {
		s.returnEnv[returnFact] = state.returnValue
		if !hadPrevious || previous != state.returnValue {
			changed |= summaryReturnChanged
		}
	} else {
		delete(s.returnEnv, returnFact)
		if hadPrevious {
			changed |= summaryReturnChanged
		}
	}
	return changed
}

func (s *functionSummarySCCSolver) CertifyComponent(
	component []string,
	plans map[string]functionSemanticPlan,
) {
	external := s.ComponentExternalCapabilities(component)
	functions := make([]pksummary.SummaryFunction, 0, len(component))
	catalog := s.verificationContext.SourceCatalog()
	for _, name := range component {
		claim := s.summaries[name]
		requestGate, requestPure := s.gateRequests[name], s.pureTokenRequests[name]
		includeSource := s.capabilityRequests[name] || requestGate || plans[name].returnStateRequired
		header, declarations, sourceLineCount, definitionEndLine, sourceLines := summarySourceSignature(s.bodies[name], includeSource)
		definitionIdentity := fmt.Sprintf("%s:%d", s.bodies[name].Source.Path, s.bodies[name].At.Line)
		proofFunction := pksummary.SummaryFunction{
			Name: name, DefinitionIdentity: definitionIdentity,
			NamePolicy:        s.namePolicy,
			SyntaxPolicy:      s.contexts[name].syntaxPolicy,
			Profile:           flowcertificate.ProofEngineProfile(s.config.engine),
			Debug:             s.config.Debug,
			RequestCapability: s.capabilityRequests[name] || requestGate,
			Header:            header, Declarations: declarations,
			SourceLineCount: sourceLineCount, DefinitionEndLine: definitionEndLine,
			SourceLines:              sourceLines,
			RequestParameterizedGate: requestGate,
			RequestPureToken:         requestPure,
			RequestBranchReturn:      s.branchRequests[name] && claim.ReturnExpression == "" && !claim.ReturnValue.IsConstant(),
			PureHelpers:              s.PureHelpersForOwner(name, plans[name]),
			ReturnDirective:          plans[name].returnPlan.ReturnDirective,
			Parameters:               append([]string(nil), s.contexts[name].function.ParamNames...),
			ParameterTargets:         append([]string(nil), s.contexts[name].function.ParamTargets...),
			RefParameters:            append([]bool(nil), s.contexts[name].function.ParamRefs...),
			ParameterDefaults:        append([]string(nil), s.contexts[name].function.ParamDefaults...),
			ParameterOptional:        append([]bool(nil), s.contexts[name].function.ParamOptional...),
			StringReturn:             s.contexts[name].function.StringReturn,
			CFG:                      plans[name].witness.Cfg, Calls: plans[name].witness.Calls,
			ClaimEffects:                   uint64(claim.Effects),
			ClaimUnknown:                   uint64(claim.UnknownEffects),
			ClaimWrites:                    uint8(claim.UnknownWrites),
			ClaimMutations:                 kernelSummaryMutations(claim, s.namePolicy),
			ClaimMayReturn:                 claim.ReturnState != flowcall.FunctionReturnNever,
			ClaimReturn:                    flowcertificate.KernelProofValue(claim.ReturnValue),
			ClaimExpression:                claim.ReturnExpression,
			ClaimDependencies:              append([]uint64(nil), claim.ReturnDeps.Formals...),
			ClaimGlobalDependencies:        append([]string(nil), claim.ReturnDeps.Globals...),
			ClaimGlobalElementDependencies: append([]string(nil), claim.ReturnDeps.GlobalElements...),
			ClaimPure:                      claim.ReturnPure,
			ClaimRefValues:                 kernelSummaryValues(claim.RefValues),
			ClaimRefElements:               kernelNestedSummaryValues(claim.RefElementValues),
			ClaimGlobalValues:              kernelStringSummaryValues(claim.GlobalValues),
			GlobalDeclarations:             summaryGlobalEvidence(s.globals, claim, catalog),
			Context:                        s.verificationContext,
			RequireSourceDeclarations:      catalog != nil,
			CharacterCatalog:               s.catalog,
			ClaimCharacterCount:            flowcertificate.KernelProofValue(flowcall.SummaryCharacterCountValue(claim)),
			ClaimResources:                 kernelStringSummaryValues(claim.ResourceValues),
		}
		proofFunction.CFG.NamePolicy = s.namePolicy
		proofFunction.CFG.SyntaxPolicy = proofFunction.SyntaxPolicy
		proofFunction.CFG.Profile = proofFunction.Profile
		if proofFunction.CFG.Authority != nil {
			proofFunction.CFG.Authority = proofFunction.CFG.Authority.WithSyntax(proofFunction.SyntaxPolicy)
		}
		functions = append(functions, proofFunction)
	}
	if s.metrics != nil {
		sourceNodes := 0
		for _, function := range functions {
			sourceNodes += len(function.CFG.Nodes)
		}
		s.metrics.RecordSummaryVerification(len(functions), sourceNodes)
	}
	finishKernel := s.stageTimer.Begin("kernel-summary-certify")
	certified, revisions, _ := s.VerifySummaryClaims(functions, external)
	finishKernel()
	for _, name := range component {
		summary := s.summaries[name]
		applySummaryVerification(&summary, name, certified[name], s.namePolicy)
		summary.SourceRevision = revisions[name]
		s.summaries[name] = summary
		s.UpdateNonReturningTarget(name, summary)
		// Certification may replace an equal-sized mutation footprint with
		// a different target. Never retain a pre-certification merge.
		s.effectCache.Bump(name)
	}
}

func (s *functionSummarySCCSolver) UpdateNonReturningTarget(name string, summary flowcall.Summary) {
	target, known := s.namePolicy.Normalize(pkpolicy.NameFunctions, name)
	if !known || target == "" {
		return
	}
	if flowcall.SummaryProvenNonReturning(summary) {
		s.nonReturningTargets[target] = true
	} else {
		delete(s.nonReturningTargets, target)
	}
}

func (s *functionSummarySCCSolver) ComponentExternalCapabilities(component []string) map[string]*pksummary.SummaryCapability {
	inComponent := make(map[string]bool, len(component))
	for _, name := range component {
		inComponent[name] = true
	}
	external := make(map[string]*pksummary.SummaryCapability)
	for owner := range inComponent {
		for _, invocation := range s.graph[owner] {
			target := invocation.Target
			if inComponent[target] {
				continue
			}
			if _, builtin := proofcontracts.VerifierContracts[target]; builtin {
				continue
			}
			if summary, ok := s.summaries[target]; ok && summary.Capability.Valid() &&
				summary.SourceRevision.Valid() && summary.Capability.ValidForRevision(summary.SourceRevision) {
				external[target] = summary.Capability
			}
		}
	}
	return external
}

func applySummaryVerification(summary *flowcall.Summary, name string, verification pksummary.SummaryVerification, policies ...pkpolicy.NamePolicy) {
	summary.Certified = 0
	summary.CertifiedPost = flowcall.PostValueCertification{}
	summary.LiteralGate = gate.LiteralReturnGate{}
	summary.ParameterizedGate = gate.ParameterizedReturnGate{}
	summary.BranchReturn = gate.BranchReturnGate{}
	if verification.BranchReturn.Name() == "" {
		summary.BranchPlan = nil
	}
	summary.PureFunction = gate.PureFunctionToken{}
	summary.PostTokens = append(summary.PostTokens[:0], verification.PostTokens...)
	summary.PreservationToken = verification.Preservation
	summary.Capability = verification.Capability
	if !verification.CallClaims {
		summary.ReturnState, summary.MayReturn = flowcall.FunctionReturnMay, true
		return
	}

	posts := verification.PostIndex(name)
	applySummaryVerifiedFields(summary, name, verification, posts, policies...)
	applySummaryVerifiedGates(summary, verification)
	if summary.Certified&(flowcall.SummaryCertifiedWrites|flowcall.SummaryCertifiedMutationFootprint) ==
		flowcall.SummaryCertifiedWrites|flowcall.SummaryCertifiedMutationFootprint {
		summary.CertifiedPost.Refs = certifiedRefPostTokens(summary, verification, posts)
		summary.CertifiedPost.RefElements = certifiedRefElementPostTokens(summary, verification, posts)
		summary.CertifiedPost.Globals = certifiedGlobalPostTokens(summary, verification, posts)
	}
}

func applySummaryVerifiedFields(summary *flowcall.Summary, name string, verification pksummary.SummaryVerification, posts pksummary.SummaryPostIndex, policies ...pkpolicy.NamePolicy) {
	fields := verification.Fields
	if verification.Capability.CertifiesNonReturning(name) {
		summary.ReturnState, summary.MayReturn = flowcall.FunctionReturnNever, false
	}
	if fields&pksummary.SummaryEffects != 0 {
		summary.Certified |= flowcall.SummaryCertifiedEffects
	}
	if fields&pksummary.SummaryUnknownEffects != 0 {
		summary.Certified |= flowcall.SummaryCertifiedUnknownEffects
	}
	if fields&pksummary.SummaryWrites != 0 {
		summary.Certified |= flowcall.SummaryCertifiedWrites
	}
	if fields&pksummary.SummaryMutationFootprint != 0 {
		summary.Certified |= flowcall.SummaryCertifiedMutationFootprint
		applyKernelMutationFootprint(summary, verification.Mutations, policies...)
	}
	if fields&pksummary.SummaryMayReturn != 0 {
		summary.Certified |= flowcall.SummaryCertifiedControl
	} else if summary.ReturnState == flowcall.FunctionReturnNever {
		summary.ReturnState, summary.MayReturn = flowcall.FunctionReturnMay, true
	}
	if fields&pksummary.SummaryReturnValue != 0 {
		if verification.InferredReturn.Constant() {
			summary.ReturnValue = flowvalue.Constant(verification.InferredReturn.Min)
		}
		summary.Certified |= flowcall.SummaryCertifiedReturnValue
	}
	if fields&pksummary.SummaryReturnExpression != 0 {
		summary.Certified |= flowcall.SummaryCertifiedReturnExpression
	}
	if fields&pksummary.SummaryDependencies != 0 {
		summary.Certified |= flowcall.SummaryCertifiedDependencies
	}
	if fields&pksummary.SummaryPurity != 0 {
		summary.Certified |= flowcall.SummaryCertifiedPurity
	}
	if value, ok := verification.CharacterCountPost.Value(); ok && fields&pksummary.SummaryCharacterCountPost != 0 &&
		posts.CharacterCount(value) {
		summary.Certified |= flowcall.SummaryCertifiedCharacterCount
		flowcall.SummarySetCharacterCount(summary, flowcertificate.AbstractValueFromKernel(value))
	}
	if fields&pksummary.SummaryResourcePost != 0 {
		summary.Certified |= flowcall.SummaryCertifiedResourcePost
		summary.CertifiedPost.Resources = certifiedResourcePostTokens(summary, verification, posts)
	}
}

func certifiedRefPostTokens(
	summary *flowcall.Summary,
	verification pksummary.SummaryVerification,
	posts pksummary.SummaryPostIndex,
) map[int]bool {
	result := map[int]bool{}
	for parameter := range verification.RefValues {
		value, ok := summary.RefValues[parameter]
		if ok && posts.Ref(parameter, flowcertificate.KernelProofValue(value)) {
			result[parameter] = true
		}
	}
	return result
}

func certifiedRefElementPostTokens(
	summary *flowcall.Summary,
	verification pksummary.SummaryVerification,
	posts pksummary.SummaryPostIndex,
) map[int]map[string]bool {
	result := map[int]map[string]bool{}
	for parameter, suffixes := range verification.RefElements {
		for suffix := range suffixes {
			value, ok := summary.RefElementValues[parameter][suffix]
			if !ok || !posts.RefElement(parameter, suffix, flowcertificate.KernelProofValue(value)) {
				continue
			}
			if result[parameter] == nil {
				result[parameter] = map[string]bool{}
			}
			result[parameter][suffix] = true
		}
	}
	return result
}

func certifiedGlobalPostTokens(summary *flowcall.Summary, verification pksummary.SummaryVerification, posts pksummary.SummaryPostIndex) map[string]bool {
	result := map[string]bool{}
	for target := range verification.Globals {
		value, ok := summary.GlobalValues[target]
		if ok && posts.Global(target, flowcertificate.KernelProofValue(value)) {
			result[target] = true
		}
	}
	return result
}

func certifiedResourcePostTokens(summary *flowcall.Summary, verification pksummary.SummaryVerification, posts pksummary.SummaryPostIndex) map[string]bool {
	result := map[string]bool{}
	for target := range verification.Resources {
		value, ok := summary.ResourceValues[target]
		if ok && posts.Resource(target, flowcertificate.KernelProofValue(value)) {
			result[target] = true
		}
	}
	return result
}

func applySummaryVerifiedGates(summary *flowcall.Summary, verification pksummary.SummaryVerification) {
	if _, ok := verification.LiteralReturn.Value(); ok {
		summary.Certified |= flowcall.SummaryCertifiedLiteralGate
		summary.LiteralGate = verification.LiteralReturn
	}
	if _, ok := verification.ParameterizedReturn.EvaluateLiteralZero(); ok {
		summary.Certified |= flowcall.SummaryCertifiedParameterizedGate
		summary.ParameterizedGate = verification.ParameterizedReturn
	}
	if verification.BranchReturn.Name() != "" {
		summary.BranchReturn = verification.BranchReturn
	}
	if verification.PureFunction.Name() != "" {
		summary.PureFunction = verification.PureFunction
	}
}

func kernelSummaryMutations(summary flowcall.Summary, policies ...pkpolicy.NamePolicy) []mutation2.MutationTarget {
	mutations := make([]mutation2.MutationTarget, 0,
		len(summary.Globals)+len(summary.GlobalElements)+len(summary.RefWhole)+len(summary.RefElements)+3)
	for name := range summary.Globals {
		mutations = append(mutations, mutation2.MutationTarget{
			Kind: mutation2.MutationGlobalWhole, Name: name,
		})
	}
	for target := range summary.GlobalElements {
		name, suffix := splitSummaryArrayTarget(target)
		if name != "" && suffix != "" {
			mutations = append(mutations, mutation2.MutationTarget{
				Kind: mutation2.MutationGlobalElement, Name: name, Suffix: suffix,
			})
		}
	}
	for parameter := range summary.RefParams {
		if summary.RefWhole[parameter] || len(summary.RefElements[parameter]) == 0 {
			mutations = append(mutations, mutation2.MutationTarget{
				Kind: mutation2.MutationRefWhole, Parameter: parameter,
			})
			continue
		}
		for suffix := range summary.RefElements[parameter] {
			mutations = append(mutations, mutation2.MutationTarget{
				Kind: mutation2.MutationRefElement, Parameter: parameter, Suffix: suffix,
			})
		}
	}
	if summary.UnknownWrites&flowcall.UnknownWriteGlobals != 0 {
		mutations = append(mutations, mutation2.MutationTarget{Kind: mutation2.MutationUnknownGlobals})
	}
	if summary.UnknownWrites&flowcall.UnknownWriteReferences != 0 {
		mutations = append(mutations, mutation2.MutationTarget{Kind: mutation2.MutationUnknownRefs})
	}
	if summary.UnknownWrites&flowcall.UnknownWriteArrayElements != 0 {
		mutations = append(mutations, mutation2.MutationTarget{Kind: mutation2.MutationUnknownElements})
	}
	if len(policies) != 0 {
		return mutation2.CanonicalizeMutationTargetsWithPolicy(mutations, policies[0])
	}
	return mutation2.CanonicalizeMutationTargets(mutations)
}

func applyKernelMutationFootprint(summary *flowcall.Summary, mutations []mutation2.MutationTarget, policies ...pkpolicy.NamePolicy) {
	summary.UnknownWrites &= flowcall.UnknownWriteEngine
	summary.Globals = nil
	summary.GlobalElements = nil
	summary.RefParams = nil
	summary.RefWhole = nil
	summary.RefElements = nil
	canonical := mutation2.CanonicalMutationTargets(mutations)
	if len(policies) != 0 {
		canonical = mutation2.CanonicalMutationTargetsWithPolicy(mutations, policies[0])
	}
	for _, mutation := range canonical {
		switch mutation.Kind {
		case mutation2.MutationGlobalWhole:
			if summary.Globals == nil {
				summary.Globals = map[string]bool{}
			}
			summary.Globals[mutation.Name] = true
		case mutation2.MutationGlobalElement:
			if summary.GlobalElements == nil {
				summary.GlobalElements = map[string]bool{}
			}
			summary.GlobalElements[summaryArrayFactPrefix+mutation.Name+mutation.Suffix] = true
		case mutation2.MutationRefWhole:
			ensureSummaryRefMutation(summary, mutation.Parameter)
			summary.RefWhole[mutation.Parameter] = true
		case mutation2.MutationRefElement:
			ensureSummaryRefMutation(summary, mutation.Parameter)
			if summary.RefElements[mutation.Parameter] == nil {
				summary.RefElements[mutation.Parameter] = map[string]bool{}
			}
			summary.RefElements[mutation.Parameter][mutation.Suffix] = true
		case mutation2.MutationUnknownGlobals:
			summary.UnknownWrites |= flowcall.UnknownWriteGlobals
		case mutation2.MutationUnknownRefs:
			summary.UnknownWrites |= flowcall.UnknownWriteReferences
		case mutation2.MutationUnknownElements:
			summary.UnknownWrites |= flowcall.UnknownWriteArrayElements
		}
	}
}

func ensureSummaryRefMutation(summary *flowcall.Summary, parameter int) {
	if summary.RefParams == nil {
		summary.RefParams = map[int]bool{}
	}
	if summary.RefWhole == nil {
		summary.RefWhole = map[int]bool{}
	}
	if summary.RefElements == nil {
		summary.RefElements = map[int]map[string]bool{}
	}
	summary.RefParams[parameter] = true
}

func splitSummaryArrayTarget(target string) (string, string) {
	target = strings.TrimPrefix(target, summaryArrayFactPrefix)
	index := strings.IndexByte(target, ':')
	if index < 0 {
		return "", ""
	}
	return target[:index], target[index:]
}

func kernelSummaryValues(values map[int]flowvalue.Value) map[int]pkvalue.Value {
	if len(values) == 0 {
		return nil
	}
	out := make(map[int]pkvalue.Value, len(values))
	for index, value := range values {
		if value.Tracked() {
			out[index] = flowcertificate.KernelProofValue(value)
		}
	}
	return out
}

func kernelStringSummaryValues(values map[string]flowvalue.Value) map[string]pkvalue.Value {
	out := make(map[string]pkvalue.Value, len(values))
	for name, value := range values {
		if value.Tracked() {
			out[name] = flowcertificate.KernelProofValue(value)
		}
	}
	return out
}

func kernelNestedSummaryValues(values map[int]map[string]flowvalue.Value) map[int]map[string]pkvalue.Value {
	out := make(map[int]map[string]pkvalue.Value, len(values))
	for index, elements := range values {
		if converted := kernelStringSummaryValues(elements); len(converted) > 0 {
			out[index] = converted
		}
	}
	return out
}

func summaryGlobalEvidence(
	globals map[string]flowir.GlobalDecl,
	summary flowcall.Summary,
	catalog *proofsource.DeclarationCatalog,
) []proofsource.GlobalDeclaration {
	wanted := summaryEvidenceGlobals(summary)
	var out []proofsource.GlobalDeclaration
	for name := range wanted {
		global, ok := globals[name]
		if ok && global.Known && global.Count == 1 {
			out = append(out, summaryDeclarationEvidence(global, catalog)...)
		}
	}
	return out
}

func summaryEvidenceGlobals(summary flowcall.Summary) map[string]bool {
	wanted := map[string]bool{}
	for name := range summary.Globals {
		wanted[name] = true
	}
	for target := range summary.GlobalElements {
		if name, _ := splitSummaryArrayTarget(target); name != "" {
			wanted[name] = true
		}
	}
	for name := range summary.GlobalValues {
		wanted[globalElementBase(name)] = true
	}
	for _, name := range summary.ReturnDeps.Globals {
		wanted[name] = true
	}
	for _, target := range summary.ReturnDeps.GlobalElements {
		wanted[globalElementBase(target)] = true
	}
	return wanted
}

func summaryDeclarationEvidence(global flowir.GlobalDecl, catalog *proofsource.DeclarationCatalog) []proofsource.GlobalDeclaration {
	out := make([]proofsource.GlobalDeclaration, 0, len(global.Evidence))
	for _, evidence := range global.Evidence {
		digest := sha256.Sum256([]byte(evidence.Source))
		declaration := proofsource.GlobalDeclaration{
			Identity: fmt.Sprintf("%s:%d", evidence.At.File, evidence.At.Line),
			Source:   evidence.Source,
			SHA256:   fmt.Sprintf("%x", digest),
		}
		if catalog != nil {
			authority, ok := catalog.IssueGlobalDeclaration(declaration)
			if !ok {
				continue
			}
			declaration.SourceAuthority = &authority
		}
		out = append(out, declaration)
	}
	return out
}

func mergePostValue[K comparable](
	values map[K]flowvalue.Value,
	unknown map[K]bool,
	target K,
	value flowvalue.Value,
) bool {
	if unknown[target] || !value.Tracked() {
		return false
	}
	current, exists := values[target]
	if !exists {
		values[target] = value
		return true
	}
	if current == value {
		return false
	}
	joined := flowvalue.JoinValue(current, value)
	if joined.Tracked() {
		if joined == current {
			return false
		}
		values[target] = joined
		return true
	}
	delete(values, target)
	unknown[target] = true
	return true
}

func rejectMissingPostValue[K comparable](
	values map[K]flowvalue.Value,
	unknown map[K]bool,
	target K,
) bool {
	if _, exists := values[target]; !exists {
		return false
	}
	delete(values, target)
	unknown[target] = true
	return true
}

func mergePostValueMap[K comparable](
	values map[K]flowvalue.Value,
	unknown map[K]bool,
	post map[K]flowvalue.Value,
) bool {
	changed := false
	for target, value := range post {
		if mergePostValue(values, unknown, target, value) {
			changed = true
		}
	}
	return changed
}

func (s *functionSummarySCCSolver) MergePostValues(
	name string,
	post functionPostValues,
) bool {
	candidate := s.candidates[name]
	changed := mergePostValueMap(candidate.refValues, candidate.refUnknown, post.refs)
	if mergeRefElementPostValues(candidate, post.refElements) {
		changed = true
	}
	if mergePostValueMap(candidate.globalValues, candidate.globalUnknown, post.globals) {
		changed = true
	}
	if len(post.resources) != 0 && candidate.resourceValues == nil {
		candidate.resourceValues = map[string]flowvalue.Value{}
		candidate.resourceUnknown = map[string]bool{}
	}
	if mergePostValueMap(candidate.resourceValues, candidate.resourceUnknown, post.resources) {
		changed = true
	}
	if changed {
		s.PublishPostValues(name)
	}
	return changed
}

func mergeRefElementPostValues(
	candidate *functionSummaryCandidate,
	post map[int]map[string]flowvalue.Value,
) bool {
	changed := false
	for index, values := range post {
		if candidate.refElementValues[index] == nil {
			candidate.refElementValues[index] = map[string]flowvalue.Value{}
		}
		if candidate.refElementUnknown[index] == nil {
			candidate.refElementUnknown[index] = map[string]bool{}
		}
		if mergePostValueMap(
			candidate.refElementValues[index], candidate.refElementUnknown[index], values,
		) {
			changed = true
		}
	}
	return changed
}

func (s *functionSummarySCCSolver) FinalizeMissingPostValues(
	name string,
	post functionPostValues,
) bool {
	summary := s.summaries[name]
	context := s.contexts[name]
	refs, refElements, globalKeys := postValueTargets(summary, context, s.globals, true)
	candidate := s.candidates[name]
	changed := rejectMissingRefPostValues(candidate, refs, post.refs)
	if rejectMissingRefElementPostValues(candidate, refElements, post.refElements) {
		changed = true
	}
	if rejectMissingGlobalPostValues(candidate, globalKeys, post.globals) {
		changed = true
	}
	if rejectMissingGlobalPostValuesResource(candidate, post.resourceTargets, post.resources) {
		changed = true
	}
	if changed {
		s.PublishPostValues(name)
	}
	return changed
}

func rejectMissingGlobalPostValuesResource(
	candidate *functionSummaryCandidate,
	targets map[string]bool,
	post map[string]flowvalue.Value,
) bool {
	changed := false
	for target := range targets {
		if _, exists := post[target]; !exists &&
			rejectMissingPostValue(candidate.resourceValues, candidate.resourceUnknown, target) {
			changed = true
		}
	}
	return changed
}

func rejectMissingRefPostValues(
	candidate *functionSummaryCandidate,
	targets map[string]int,
	post map[int]flowvalue.Value,
) bool {
	changed := false
	for _, index := range targets {
		if _, exists := post[index]; !exists &&
			rejectMissingPostValue(candidate.refValues, candidate.refUnknown, index) {
			changed = true
		}
	}
	return changed
}

func rejectMissingRefElementPostValues(
	candidate *functionSummaryCandidate,
	targets map[string]refElementTarget,
	post map[int]map[string]flowvalue.Value,
) bool {
	changed := false
	for _, target := range targets {
		if _, exists := post[target.index][target.suffix]; exists {
			continue
		}
		values := candidate.refElementValues[target.index]
		if values == nil {
			continue
		}
		if candidate.refElementUnknown[target.index] == nil {
			candidate.refElementUnknown[target.index] = map[string]bool{}
		}
		if rejectMissingPostValue(
			values, candidate.refElementUnknown[target.index], target.suffix,
		) {
			changed = true
		}
	}
	return changed
}

func rejectMissingGlobalPostValues(
	candidate *functionSummaryCandidate,
	targets map[string]bool,
	post map[string]flowvalue.Value,
) bool {
	changed := false
	for target := range targets {
		if _, exists := post[target]; !exists &&
			rejectMissingPostValue(candidate.globalValues, candidate.globalUnknown, target) {
			changed = true
		}
	}
	return changed
}

func (s *functionSummarySCCSolver) PublishPostValues(name string) {
	candidate := s.candidates[name]
	summary := s.summaries[name]
	summary.RefValues = candidate.refValues
	summary.RefElementValues = candidate.refElementValues
	summary.GlobalValues = candidate.globalValues
	summary.ResourceValues = candidate.resourceValues
	s.summaries[name] = summary
}
