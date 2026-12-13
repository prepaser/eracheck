package summary

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"
	"time"

	"github.com/prepaser/eracheck/internal/model"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type functionSemanticPlan struct {
	costCallBearing     bool
	returnStateRequired bool
	structuredKind      flowcall.StructuredReturnCandidateKind
	returnPlan          flowcall.FunctionReturnPlan
	direct              flowcall.Summary
	flow                flowcall.SummaryControlFlow
	source              flowir.Source
	witness             flowcertificate.SummaryKernelPlan
	deadCalls           map[flowir.Location]bool
	deadExpressionCalls map[flowir.Location]map[string]bool
	deadCallActuals     map[flowir.Location]map[floweval.SummaryCallOccurrence]bool
	deadCallSites       map[floweval.SummaryCallSite]bool
	invocationViews     map[int]summaryInvocationViews
	// Keep original graph indexes: summaryEffectCache keys call sites by index.
	effectInvocationIndexes []int
}

type summaryInvocationViews struct {
	node, evaluated []flowcall.SummaryInvocation
	hadInvocations  bool
}

type functionPostValues struct {
	globals         map[string]flowvalue.Value
	resources       map[string]flowvalue.Value
	resourceTargets map[string]bool
	refs            map[int]flowvalue.Value
	refElements     map[int]map[string]flowvalue.Value
}

type functionSemanticResult struct {
	post           functionPostValues
	returns        functionReturnTransfer
	returnValues   summaryReturnValues
	characterCount flowvalue.Value
	mayReturn      bool
}

type functionReturnTransfer struct {
	literalValue    flowvalue.Value
	returnValue     flowvalue.Value
	canonicalReturn flowvalue.Value
	hasLiteral      bool
	hasReturn       bool
	literalPure     bool
	parameterPure   bool
}

type semanticReturnState struct {
	literalValue    flowvalue.Value
	returnValue     flowvalue.Value
	canonicalReturn flowvalue.Value
	hasLiteral      bool
	hasReturn       bool
	literalPure     bool
	parameterPure   bool
}

type functionPlanBuildOptions struct {
	invocations  map[flowir.Location][]flowcall.SummaryInvocation
	available    map[string]bool
	nonReturning map[string]bool
	engine       string
	closedWorld  bool
	scratch      *flowcfg.FunctionPlanScratch
}

type functionPlanPolicies struct {
	namePolicy   pkpolicy.NamePolicy
	syntaxPolicy pkpolicy.SyntaxPolicy
}

type solverFunctionPlanOptions struct {
	build   functionPlanBuildOptions
	engine  string
	globals map[string]flowir.GlobalDecl
}

type functionPlanExecution struct {
	globals      map[string]flowir.GlobalDecl
	locals       map[string]bool
	effects      map[string]flowcall.Summary
	invocations  map[flowir.Location][]flowcall.SummaryInvocation
	nonReturning func(string) bool
	returnEnv    flowvalue.Env
	returnState  semanticReturnState
	pure         func(bool, string) bool
	postCache    *summaryPostCache
	costTiming   *flowreport.SummaryCostTiming
}

// Only a component-local, call-free plan may reuse this immutable result.
type summaryPostCache struct {
	ready  bool
	result functionSemanticResult
}

type refElementTarget struct {
	index  int
	suffix string
}

func buildFunctionSemanticCFGWithReturnsIn(
	body flowir.Body,
	function flowir.Function,
	engine string,
	available map[string]bool,
	closedWorld bool,
	scratch *flowcfg.FunctionPlanScratch,
) (flowcfg.FunctionSemanticCFG, flowcall.FunctionReturnPlan) {
	var rawNodes []flowcfg.Node
	var rawSkip, rawNeutral []flowgraph.EdgeSet
	if scratch != nil {
		rawNodes, rawSkip, rawNeutral = scratch.Nodes, scratch.SkipEdges, scratch.NeutralEdges
	}
	nodes, returns := flowcfg.FunctionCFGNodesWithReturnPlanInto(body, function, engine, rawNodes, true)
	context := flowcfg.NewCFGBuildContext(nodes, available, closedWorld, body.Source.NamePolicy)
	context.Engine = engine
	nodes, flowEdges, flowSkip := flowcfg.BuildFunctionCFGTopologyWithContextIn(nodes, context, rawSkip)
	return flowcfg.FinishFunctionSemanticCFG(nodes, flowEdges, flowSkip, rawNeutral, context), returns
}

func buildSolverFunctionSemanticPlanIn(
	body flowir.Body,
	returnCandidate flowcall.StructuredReturnCandidateKind,
	context summaryContext,
	options solverFunctionPlanOptions,
) functionSemanticPlan {
	context.engine = options.engine
	cfg, returns := buildFunctionSemanticCFGWithReturnsIn(
		body, context.function, options.engine, options.build.available,
		options.build.closedWorld, options.build.scratch,
	)
	direct := newSparseFunctionSummary()
	collectFormalBindings(&direct, &context, options.globals)
	live := flowgraph.ReachableCFGNodes(cfg.NeutralEdges)
	for at, node := range cfg.Nodes {
		if !live[at] {
			continue
		}
		if int(node.SourceIndex) >= body.Source.LineCount() {
			continue
		}
		collectDirectEffects(
			&direct, body.Source.Line(int(node.SourceIndex)), context, options.globals,
		)
	}
	direct.RefValues = exactLeafRefValues(body, context)
	if options.build.scratch != nil {
		defer flowcfg.RecycleFunctionSemanticCFG(options.build.scratch, cfg)
	}
	plan := assembleFunctionSemanticPlan(
		body, returnCandidate, returns, cfg, options.build.invocations,
		options.build.available, options.build.closedWorld, context.function,
		functionPlanPolicies{namePolicy: context.namePolicy, syntaxPolicy: context.syntaxPolicy},
	)
	plan.returnStateRequired = functionReturnNeedsState(plan, context.function, context.locals)
	plan.direct = direct
	return plan
}

func buildFunctionSemanticPlan(
	body flowir.Body,
	returnCandidate flowcall.StructuredReturnCandidateKind,
	context summaryContext,
	_ map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	available map[string]bool,
	closedWorld bool,
) functionSemanticPlan {
	return buildFunctionSemanticPlanWithReturnsIn(
		body, returnCandidate, flowcall.FunctionReturnPlan{}, context, functionPlanBuildOptions{
			invocations: invocations,
			available:   available,
			closedWorld: closedWorld,
		},
	)
}

func buildFunctionSemanticPlanIn(
	body flowir.Body,
	returnCandidate flowcall.StructuredReturnCandidateKind,
	context summaryContext,
	options functionPlanBuildOptions,
) functionSemanticPlan {
	return buildFunctionSemanticPlanWithReturnsIn(
		body, returnCandidate, flowcall.FunctionReturnPlan{}, context, options,
	)
}

func buildFunctionSemanticPlanWithReturnsIn(
	body flowir.Body,
	returnCandidate flowcall.StructuredReturnCandidateKind,
	returnPlan flowcall.FunctionReturnPlan,
	context summaryContext,
	options functionPlanBuildOptions,
) functionSemanticPlan {
	cfg := flowcfg.BuildFunctionSemanticCFGIn(body, options.available, options.nonReturning, options.engine, options.closedWorld, options.scratch)
	if options.scratch != nil {
		defer flowcfg.RecycleFunctionSemanticCFG(options.scratch, cfg)
	}
	plan := assembleFunctionSemanticPlan(
		body, returnCandidate, returnPlan, cfg, options.invocations,
		options.available, options.closedWorld, context.function,
		functionPlanPolicies{namePolicy: context.namePolicy, syntaxPolicy: context.syntaxPolicy},
	)
	plan.returnStateRequired = functionReturnNeedsState(plan, context.function, context.locals)
	return plan
}

func assembleFunctionSemanticPlan(
	body flowir.Body,
	returnCandidate flowcall.StructuredReturnCandidateKind,
	returnPlan flowcall.FunctionReturnPlan,
	cfg flowcfg.FunctionSemanticCFG,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	available map[string]bool,
	closedWorld bool,
	function flowir.Function,
	policies functionPlanPolicies,
) functionSemanticPlan {
	if len(cfg.Nodes) == 1 {
		returnPlan.Structured = flowcall.StructuredReturnPlan{IncludeDefault: true, Valid: true}
		plan := functionSemanticPlan{returnPlan: returnPlan, structuredKind: returnCandidate}
		prepareSummaryInvocationViews(&plan, invocations)
		return plan
	}
	parameterReturns := structuredReturnPlanFromCFG(cfg.Nodes, cfg.NeutralEdges)
	live := flowgraph.ReachableCFGNodes(cfg.NeutralEdges)
	deadCalls := make(map[flowir.Location]bool)
	deadExpressions := make(map[flowir.Location]map[string]bool)
	deadActuals := make(map[flowir.Location]map[floweval.SummaryCallOccurrence]bool)
	deadSites := make(map[floweval.SummaryCallSite]bool)
	for at, node := range cfg.Nodes {
		if !live[at] && node.Location().Line > 0 {
			deadCalls[node.Location()] = true
		}
		if len(invocations[node.Location()]) > 0 && int(node.SourceIndex) < body.Source.LineCount() {
			active, dead, parsed := floweval.SummaryStatementCallPaths(body.Source.Line(int(node.SourceIndex)))
			if parsed && len(dead) > 0 {
				line := body.Source.Line(int(node.SourceIndex))
				if !flowir.IsStaticCall(line.Statement().Command) {
					if liveCalls, deadCalls, ok := floweval.SummaryStatementCallOccurrences(line); ok {
						for call := range liveCalls {
							delete(deadCalls, call)
						}
						for _, invocation := range invocations[line.Location()] {
							if invocation.Site == 0 {
								continue
							}
							if call, bound := floweval.SummaryInvocationOccurrenceAt(line, invocation); bound && deadCalls[call] {
								deadSites[floweval.InvocationSite(invocation)] = true
							}
						}
						if len(deadCalls) > 0 {
							deadActuals[node.Location()] = deadCalls
						}
					}
				}
				for name := range active {
					delete(dead, name)
				}
				if len(dead) > 0 {
					deadExpressions[node.Location()] = dead
				}
			}
		}
	}

	if len(deadCalls) != 0 && function.Expression {
		builder := floweval.NewFunctionReturnPlanBuilder(function, returnPlan.Engine, body.Source.NamePolicy)
		for _, line := range body.Statements(body.Source) {
			if !deadCalls[line.Location()] {
				builder.Consume(line)
			}
		}
		livePlan := builder.Finish()
		livePlan.AllCalls = returnPlan.AllCalls
		livePlan.DirectUnsafe = livePlan.DirectUnsafe || returnPlan.DirectUnsafe
		returnPlan = livePlan
	}
	var returns flowcall.StructuredReturnPlan
	switch returnCandidate {
	case flowcall.StructuredReturnCFG:
		returns = parameterReturns
	case flowcall.StructuredReturnDefault:
		returns = flowcall.StructuredReturnPlan{IncludeDefault: true, Valid: true}
	}

	plan := functionSemanticPlan{
		structuredKind:      returnCandidate,
		returnPlan:          withStructuredReturnPlan(returnPlan, returns, parameterReturns),
		flow:                summaryControlFlowFromFunction(cfg.Nodes, cfg.FlowEdges, body),
		source:              body.Source,
		witness:             buildSummaryKernelPlanWithPolicies(cfg.Nodes, invocations, available, closedWorld, policies),
		deadCalls:           deadCalls,
		deadExpressionCalls: deadExpressions,
		deadCallActuals:     deadActuals,
		deadCallSites:       deadSites,
	}
	prepareSummaryInvocationViews(&plan, invocations)
	return plan
}

func prepareSummaryInvocationViews(plan *functionSemanticPlan, invocations map[flowir.Location][]flowcall.SummaryInvocation) {
	if plan == nil || len(plan.flow.Nodes) == 0 {
		return
	}
	var views map[int]summaryInvocationViews
	for index, node := range plan.flow.Nodes {
		all := floweval.SummaryNodeInvocations(node, plan.source, invocations)
		if len(all) == 0 {
			if node.Source < 0 || int(node.Source) >= plan.source.LineCount() ||
				len(invocations[plan.source.Line(int(node.Source)).Location()]) == 0 {
				continue
			}
		}
		view := summaryInvocationViews{node: all, evaluated: all, hadInvocations: len(all) != 0}
		if node.Source < 0 || int(node.Source) >= plan.source.LineCount() {
			view.evaluated = all
		} else {
			ir := plan.source.Line(int(node.Source))
			view.evaluated = floweval.EvaluatedSummaryInvocations(ir, all)
			view.hadInvocations = view.hadInvocations || floweval.SummaryInvocationsAllDead(ir, invocations[ir.Location()])
		}
		if views == nil {
			views = make(map[int]summaryInvocationViews)
		}
		views[index] = view
	}
	plan.invocationViews = views
}

func prepareSummaryEffectInvocationIndexes(plan *functionSemanticPlan, graph []flowcall.SummaryInvocation) {
	if plan == nil || len(graph) == 0 {
		return
	}
	indexes := make([]int, 0, len(graph))
	for index, invocation := range graph {
		if invocation.Site != 0 && plan.deadCallSites[floweval.InvocationSite(invocation)] {
			continue
		}
		if invocation.At.Line > 0 && plan.deadCalls[invocation.At] {
			continue
		}
		if invocation.At.Line > 0 && plan.deadExpressionCalls[invocation.At][flowir.Key(invocation.Target)] {
			continue
		}
		if dead := plan.deadCallActuals[invocation.At]; len(dead) > 0 && dead[floweval.SummaryInvocationOccurrence(invocation)] {
			continue
		}
		indexes = append(indexes, index)
	}
	plan.effectInvocationIndexes = indexes
}

func withStructuredReturnPlan(
	plan flowcall.FunctionReturnPlan,
	structured, parameter flowcall.StructuredReturnPlan,
) flowcall.FunctionReturnPlan {
	plan.Structured = structured
	plan.ParameterReturns = parameter.Returns
	plan.ParameterDefault = parameter.IncludeDefault
	plan.ParameterValid = parameter.Valid
	return plan
}

func buildSummaryKernelPlanWithPolicies(
	nodes []flowcfg.Node,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	available map[string]bool,
	closedWorld bool,
	policies functionPlanPolicies,
) flowcertificate.SummaryKernelPlan {
	namePolicy, syntaxPolicy := policies.namePolicy, policies.syntaxPolicy
	if len(nodes) > 0 {
		nodes = nodes[:len(nodes)-1]
	}
	calls := map[int][]pksummary.SummaryCall{}
	cfg := flowproof.KernelCFGCertificate(flowproof.ProofCFGCertificate{
		Nodes: nodes, Available: available, ClosedProfile: closedWorld, NamePolicy: namePolicy, SyntaxPolicy: syntaxPolicy,
	}, false)
	if cfg.Authority != nil {
		cfg.Authority = cfg.Authority.WithSyntax(syntaxPolicy)
	}
	if len(nodes) > 0 {
		cfg.Profile = flowcertificate.StatementEngineProfile(flowcfg.CfgNodeIR(nodes[0]))
	}
	for i, node := range nodes {
		for _, invocation := range invocations[node.Location()] {
			if invocation.Target == "" || invocation.BuiltinEffect != 0 {
				continue
			}
			if seed := flowproof.AuthenticatedSummaryFormSeed(node, invocation); seed != nil {
				cfg.Nodes[i].Target = invocation.Target
				cfg.Nodes[i].DynamicTarget = true
				cfg.Nodes[i].FormTarget = seed.Proof.Binding()
			} else if invocation.FormSeed != nil {
				continue
			}
			calls[i] = append(calls[i], pksummary.SummaryCall{
				Target: invocation.Target, Optional: invocation.Optional,
				Tail: invocation.Tail, DefinitelyPresent: invocation.DefinitelyPresent,
			})
		}
	}
	return flowcertificate.SummaryKernelPlan{
		Cfg:   cfg,
		Calls: calls,
	}
}

func (s *functionSummarySCCSolver) PlanExecution(
	state *functionSummaryCandidate,
	nonReturning func(string) bool,
) functionPlanExecution {
	return functionPlanExecution{
		globals: s.globals, effects: s.summaries, invocations: s.invocations,
		nonReturning: nonReturning, returnEnv: s.returnEnv,
		returnState: semanticReturnState{
			literalValue: state.literalValue, returnValue: state.returnValue,
			canonicalReturn: state.canonicalReturn,
			hasLiteral:      state.hasLiteral, hasReturn: state.hasReturn,
			literalPure: state.literalPure, parameterPure: state.parameterPure,
		},
		pure: s.CandidatePure,
	}
}

func executeFunctionSemanticPlan(
	plan functionSemanticPlan,
	context summaryContext,
	execution functionPlanExecution,
) functionSemanticResult {
	var result functionSemanticResult
	if execution.costTiming != nil {
		execution.costTiming.FinishReturns()
	}
	if execution.postCache != nil && execution.postCache.ready {
		result = execution.postCache.result
		var started time.Time
		if execution.costTiming != nil && execution.costTiming.Enabled {
			started = time.Now()
		}
		result.returns = collectFunctionReturnTransfer(
			plan, context.function, execution.globals,
			execution.returnState, execution.pure, result.returnValues,
		)
		if !started.IsZero() {
			execution.costTiming.RecordReturnClassification(started)
		}
	} else {
		result = executeFunctionSemanticFlow(plan, context, execution)
		if execution.postCache != nil {
			execution.postCache.result, execution.postCache.ready = result, true
		}
	}
	if execution.costTiming != nil {
		execution.costTiming.FinishPost()
	}
	return result
}

func executeFunctionSemanticFlow(plan functionSemanticPlan, context summaryContext, execution functionPlanExecution) functionSemanticResult {
	summary := execution.effects[flowir.StateName(context.namePolicy, pkpolicy.NameFunctions, context.function.Name)]
	refs, refElements, globalKeys := postValueTargets(
		summary, context, execution.globals, true,
	)
	postTargets := summaryFunctionPostTargets(
		plan, execution.effects, execution.invocations,
		summary.Effects&contracts.EffectCharacter != 0,
		flowcertificate.ProofEngineProfile(context.engine),
	)
	resources := postTargets.resources
	result := functionSemanticResult{}
	trackCharacter := postTargets.characterSeeded
	trackFacts := len(refs) != 0 || len(refElements) != 0 || len(globalKeys) != 0 || len(resources) != 0 || trackCharacter
	trackReturnState := plan.returnStateRequired
	var returnStarted time.Time
	if execution.costTiming != nil && execution.costTiming.Enabled {
		returnStarted = time.Now()
	}
	returnValues := neutralFunctionReturnValues(plan, context.function, execution.returnEnv)
	if !returnStarted.IsZero() {
		execution.costTiming.RecordReturnClassification(returnStarted)
	}
	initial := flowvalue.Env{}
	floweval.AddAbstractEngineFact(initial, context.engine)
	if trackReturnState {
		initial = execution.returnEnv
	}
	flowResult := executeSummaryNodeFlow(
		plan.flow, plan.source, execution.effects, execution.invocations,
		execution.nonReturning,
		summaryPostValueTargets{
			refs: refs, refElements: refElements, globals: globalKeys, resources: resources,
			character: trackCharacter,
		},
		plan, context.function, execution.returnState,
		execution.globals, execution.pure, execution.costTiming, trackFacts, returnValues,
		initial, trackReturnState,
	)
	result.returns = flowResult.returns
	result.returnValues = flowResult.returnValues
	if trackFacts {
		result.post = flowResult.post
		result.post.resourceTargets = resources
	}
	if trackCharacter && flowResult.characterCount.IsConstant() && flowResult.characterCount.Min >= 0 {
		result.characterCount = flowResult.characterCount
	}
	result.mayReturn = flowResult.mayReturn
	return result
}

func collectFunctionReturnTransfer(
	plan functionSemanticPlan,
	f flowir.Function,
	globals map[string]flowir.GlobalDecl,
	state semanticReturnState,
	pure func(bool, string) bool,
	values summaryReturnValues,
) functionReturnTransfer {
	evaluator := functionReturnEvaluator{
		plan: plan.returnPlan, function: f, globals: globals,
		state: state, pure: pure,
	}
	evaluator.ProvePure(true)
	literal := values.literal
	structured := values.structured
	if literal.Tracked() {
		evaluator.state.literalValue, evaluator.state.hasLiteral = literal, true
	}
	if plan.returnStateRequired {
		if flowReturnValue(values, f) {
			evaluator.state.returnValue, evaluator.state.hasReturn = values.flow, true
		} else {
			evaluator.state.returnValue, evaluator.state.hasReturn = flowvalue.Value{}, false
		}
	} else if evaluator.state.hasLiteral {
		evaluator.state.returnValue = evaluator.state.literalValue
		evaluator.state.hasReturn = true
	} else if (!evaluator.state.canonicalReturn.Tracked() || len(f.ParamNames) == 0) && f.Expression && f.Definite &&
		!f.Ambiguous && !f.Duplicate && values.valid {
		if value, ok := structured, structured.Tracked(); ok {
			evaluator.state.returnValue, evaluator.state.hasReturn = value, true
		}
	}
	evaluator.ProvePure(false)
	return functionReturnTransfer{
		literalValue:    evaluator.state.literalValue,
		returnValue:     evaluator.state.returnValue,
		canonicalReturn: evaluator.state.canonicalReturn,
		hasLiteral:      evaluator.state.hasLiteral,
		hasReturn:       evaluator.state.hasReturn,
		literalPure:     evaluator.state.literalPure,
		parameterPure:   evaluator.state.parameterPure,
	}
}

func flowReturnValue(values summaryReturnValues, f flowir.Function) bool {
	return f.Expression && f.Definite && !f.Ambiguous && !f.Duplicate &&
		values.flowFound && values.flowValid && values.flow.Tracked() &&
		(values.flow.Kind == flowvalue.StringValue) == f.StringReturn
}

func literalReturnValue(plan flowcall.FunctionReturnPlan, f flowir.Function, env flowvalue.Env) flowvalue.Value {
	if plan.LiteralInvalid || !f.Expression || len(plan.LiteralReturns) == 0 {
		return flowvalue.Value{}
	}
	value := flowvalue.Value{}
	for _, ref := range plan.LiteralReturns {
		current := floweval.EvalAbstractID(ref.Arena, ref.ID, env)
		if !current.Tracked() || current.Kind == flowvalue.IntervalValue && !current.IsConstant() ||
			value.Tracked() && value != current {
			return flowvalue.Value{}
		}
		value = current
	}
	if value.Kind == flowvalue.StringValue && !f.StringReturn || value.Kind == flowvalue.IntervalValue && f.StringReturn {
		return flowvalue.Value{}
	}
	return value
}

func functionDefaultReturn(f flowir.Function) flowvalue.Value {
	if f.StringReturn {
		return flowvalue.StringConstant("")
	}
	return flowvalue.Constant(0)
}

func neutralFunctionReturnValues(plan functionSemanticPlan, f flowir.Function, env flowvalue.Env) summaryReturnValues {
	values := summaryReturnValues{valid: true}
	values.literal = literalReturnValue(plan.returnPlan, f, env)
	switch plan.structuredKind {
	case flowcall.StructuredReturnDefault:
		values.Add(functionDefaultReturn(f))
	case flowcall.StructuredReturnCFG:
		values.structured, values.valid = neutralStructuredReturnValue(plan.returnPlan.Structured, f, env)
	default:
		values.valid = false
	}
	if values.structured.Kind == flowvalue.StringValue && !f.StringReturn ||
		values.structured.Kind == flowvalue.IntervalValue && f.StringReturn {
		values.valid = false
	}
	return values
}

type functionReturnEvaluator struct {
	plan     flowcall.FunctionReturnPlan
	function flowir.Function
	globals  map[string]flowir.GlobalDecl
	state    semanticReturnState
	pure     func(bool, string) bool
}

func (e *functionReturnEvaluator) ProvePure(parameter bool) bool {
	known, eligible := e.state.literalPure, e.plan.PureShape && e.state.hasReturn
	if parameter {
		known, eligible = e.state.parameterPure, e.plan.ParameterShape
	}
	if known || !eligible {
		return false
	}
	for _, call := range e.plan.Calls {
		callee := flowir.FunctionReferenceName(e.plan.NamePolicy, call)
		if !floweval.PureAbstractBuiltin(callee) && !e.pure(parameter, callee) {
			return false
		}
	}
	if !parameter {
		e.state.literalPure = true
		return true
	}
	e.state.parameterPure = true
	value, ok := canonicalParameterReturn(e.plan, e.function, e.globals, func(callee string) bool {
		return callee == flowir.FunctionReferenceName(e.plan.NamePolicy, e.function.Name) || e.pure(true, callee)
	}, e.plan.NamePolicy)
	if ok {
		e.state.canonicalReturn = value
	}
	return true
}

type summaryPostValueTargets struct {
	refs        map[string]int
	refElements map[string]refElementTarget
	globals     map[string]bool
	resources   map[string]bool
	character   bool
}

type summaryFlowResult struct {
	post           functionPostValues
	returns        functionReturnTransfer
	returnValues   summaryReturnValues
	characterCount flowvalue.Value
	mayReturn      bool
}

type summaryReturnValues struct {
	structured flowvalue.Value
	literal    flowvalue.Value
	flow       flowvalue.Value
	found      bool
	valid      bool
	flowFound  bool
	flowValid  bool
}

func executeSummaryNodeFlow(
	flow flowcall.SummaryControlFlow,
	source flowir.Source,
	effects map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	nonReturning func(string) bool,
	targets summaryPostValueTargets,
	semanticPlan functionSemanticPlan,
	function flowir.Function,
	returnState semanticReturnState,
	globals map[string]flowir.GlobalDecl,
	pure func(bool, string) bool,
	costTiming *flowreport.SummaryCostTiming,
	trackState bool,
	returnValues summaryReturnValues,
	initial flowvalue.Env,
	trackReturnState bool,
) summaryFlowResult {
	execution := summaryFlowExecution{
		flow: flow, source: source, effects: effects, invocations: invocations,
		nonReturning: nonReturning, targets: targets,
		semanticPlan: semanticPlan, function: function,
		returnState: returnState, globals: globals, pure: pure, costTiming: costTiming,
		trackState: trackState || trackReturnState, initial: initial,
		result: summaryFlowResult{returnValues: returnValues},
	}
	return execution.Run()
}

type summaryFlowExecution struct {
	flow         flowcall.SummaryControlFlow
	source       flowir.Source
	effects      map[string]flowcall.Summary
	invocations  map[flowir.Location][]flowcall.SummaryInvocation
	nonReturning func(string) bool
	targets      summaryPostValueTargets
	semanticPlan functionSemanticPlan
	function     flowir.Function
	returnState  semanticReturnState
	globals      map[string]flowir.GlobalDecl
	pure         func(bool, string) bool
	costTiming   *flowreport.SummaryCostTiming
	trackState   bool
	initial      flowvalue.Env
	reached      []bool
	states       []flowvalue.Env
	terminal     map[int]flowvalue.Env
	work         []int
	result       summaryFlowResult
	widening     flowcfg.FactWideningTracker
}

func (e *summaryFlowExecution) Run() summaryFlowResult {
	if !e.trackState {
		return e.RunControlOnly()
	}
	e.states = make([]flowvalue.Env, len(e.flow.Nodes))
	e.terminal = make(map[int]flowvalue.Env)
	if len(e.states) == 0 {
		e.result.mayReturn = true
		e.AddFlowReturnValue(functionDefaultReturn(e.function))
		e.CollectFunctionReturnTransfer()
		return e.result
	}
	e.states[0] = flowvalue.CloneEnv(e.initial)
	e.work = append(e.work, 0)
	for len(e.work) > 0 {
		at := e.work[len(e.work)-1]
		e.work = e.work[:len(e.work)-1]
		e.Process(at)
	}
	if e.semanticPlan.returnStateRequired {
		e.CollectStableFlowReturnValues()
	}
	e.CollectPostValues()
	e.CollectFunctionReturnTransfer()
	return e.result
}

func (e *summaryFlowExecution) CollectFunctionReturnTransfer() {
	var started time.Time
	if e.costTiming != nil && e.costTiming.Enabled {
		started = time.Now()
	}
	e.result.returns = collectFunctionReturnTransfer(
		e.semanticPlan, e.function, e.globals,
		e.returnState, e.pure, e.result.returnValues,
	)
	if !started.IsZero() {
		e.costTiming.RecordReturnClassification(started)
	}
}

func (e *summaryFlowExecution) RunControlOnly() summaryFlowResult {
	e.result.returns = collectFunctionReturnTransfer(
		e.semanticPlan, e.function, e.globals,
		e.returnState, e.pure, e.result.returnValues,
	)
	e.reached = make([]bool, len(e.flow.Nodes))
	if len(e.reached) == 0 {
		e.result.mayReturn = true
		return e.result
	}
	e.work = append(e.work, 0)
	for len(e.work) > 0 {
		at := e.work[len(e.work)-1]
		e.work = e.work[:len(e.work)-1]
		if e.reached[at] {
			continue
		}
		e.reached[at] = true
		if at == len(e.flow.Nodes)-1 {
			e.result.mayReturn = true
			continue
		}
		node := e.flow.Nodes[at]
		outcome := e.SourceCompletion(at, node)
		if outcome.Control == execution.Return {
			e.result.mayReturn = true
		}
		if outcome.Control == execution.Continue {
			for edge := 0; edge < e.flow.Edges[at].Len(); edge++ {
				e.work = append(e.work, e.flow.Edges[at].At(edge))
			}
		}
	}
	return e.result
}

func (e *summaryFlowExecution) Process(at int) {
	if e.states[at] == nil {
		return
	}
	node := e.flow.Nodes[at]
	out, outcome := e.ExecuteAt(at, node, e.states[at])
	if outcome.Control == execution.Return {
		e.result.mayReturn = true
		if node.Returns {
			e.terminal[at] = out
		}
	}
	if outcome.Control != execution.Continue {
		return
	}
	if at == len(e.flow.Nodes)-1 {
		e.result.mayReturn = true
		return
	}
	e.Propagate(at, out)
}

func (e *summaryFlowExecution) CollectStableFlowReturnValues() {
	values := &e.result.returnValues
	values.flow, values.flowFound, values.flowValid = flowvalue.Value{}, false, false
	last := len(e.flow.Nodes) - 1
	for at, state := range e.states {
		if state == nil {
			continue
		}
		if at == last {
			e.AddFlowReturnValue(functionDefaultReturn(e.function))
			continue
		}
		node := e.flow.Nodes[at]
		if e.SourceCompletion(at, node).Control == execution.Return {
			e.CollectFlowReturn(at, node, state)
		}
	}
}

func (e *summaryFlowExecution) CollectFlowReturn(at int, node flowcall.SummaryControlFlowNode, state flowvalue.Env) {
	if node.Source < 0 || int(node.Source) >= e.source.LineCount() {
		e.InvalidateFlowReturn()
		return
	}
	ir := e.source.Line(int(node.Source))
	switch ir.Statement().Command {
	case "RETURNF":
		operand := ir.CachedExpression()
		if !operand.Parsed || operand.Arena == nil {
			e.InvalidateFlowReturn()
			return
		}
		e.AddFlowReturnValue(floweval.EvalAbstractID(operand.Arena, operand.Expression, state))
	case "RETURN", "RETURNFORM":
		e.AddFlowReturnValue(functionDefaultReturn(e.function))
	default:
		e.InvalidateFlowReturn()
	}
}

func (e *summaryFlowExecution) AddFlowReturnValue(value flowvalue.Value) {
	values := &e.result.returnValues
	if !value.Tracked() || (value.Kind == flowvalue.StringValue) != e.function.StringReturn {
		e.InvalidateFlowReturn()
		return
	}
	if !values.flowFound {
		values.flow, values.flowFound, values.flowValid = value, true, true
		return
	}
	values.flow = flowvalue.JoinValue(values.flow, value)
	if !values.flow.Tracked() {
		e.InvalidateFlowReturn()
	}
}

func (e *summaryFlowExecution) InvalidateFlowReturn() {
	e.result.returnValues.flowFound = true
	e.result.returnValues.flowValid = false
	e.result.returnValues.flow = flowvalue.Value{}
}

func functionReturnNeedsState(plan functionSemanticPlan, f flowir.Function, locals map[string]bool) bool {
	if !f.Expression || len(locals) == 0 {
		return false
	}
	assigned := map[string]bool{}
	for _, node := range plan.flow.Nodes {
		if node.Source < 0 || int(node.Source) >= plan.source.LineCount() {
			continue
		}
		ir := plan.source.Line(int(node.Source))
		if assignment, ok := ir.CachedAssignment(); ok && assignment.Operator == "=" {
			target, valid := assignment.Target.Node()
			if valid && target.Kind == model.ExprName {
				name := flowir.StateName(plan.source.NamePolicy, pkpolicy.NameVariables, assignment.Target.Arena.SymbolValue(target.Symbol()))
				if locals[name] && !functionRefLocal(f, name, plan.source.NamePolicy) {
					assigned[name] = true
				}
			}
		}
	}
	if len(assigned) == 0 {
		return false
	}
	for _, node := range plan.flow.Nodes {
		if node.Source < 0 || int(node.Source) >= plan.source.LineCount() {
			continue
		}
		ir := plan.source.Line(int(node.Source))
		if ir.Statement().Command != "RETURNF" {
			continue
		}
		operand := ir.CachedExpression()
		matched := false
		if operand.Parsed {
			flowcfg.VisitExpressionSymbols(operand.Arena, operand.Expression, func(name string) {
				name = flowir.StateName(plan.source.NamePolicy, pkpolicy.NameVariables, name)
				matched = matched || assigned[name] && locals[name] && !functionRefLocal(f, name, plan.source.NamePolicy)
			})
		}
		if matched {
			return true
		}
	}
	return false
}

func functionRefLocal(f flowir.Function, name string, policies ...pkpolicy.NamePolicy) bool {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	name = flowir.StateName(policy, pkpolicy.NameVariables, name)
	for index, parameter := range f.ParamNames {
		if index >= len(f.ParamRefs) || !f.ParamRefs[index] {
			continue
		}
		if flowir.StateName(policy, pkpolicy.NameVariables, parameter) == name {
			return true
		}
		if index < len(f.ParamTargets) {
			rawBase, _, _ := strings.Cut(f.ParamTargets[index], ":")
			base := flowir.StateName(policy, pkpolicy.NameVariables, rawBase)
			if base == name {
				return true
			}
		}
	}
	return false
}

func (e *summaryFlowExecution) CollectPostValues() {
	var accumulator summaryPostAccumulator
	exit := len(e.flow.Nodes) - 1
	for index, node := range e.flow.Nodes {
		state := e.states[index]
		if state == nil {
			continue
		}
		isExit := index == exit
		if node.Returns {
			if terminal := e.terminal[index]; terminal != nil {
				state = terminal
			}
		}
		if isExit || node.Returns {
			accumulator.Add(state, e.targets)
		}
	}
	if accumulator.paths == 0 {
		return
	}
	e.result.post = functionPostValues{
		globals:     accumulator.Globals(e.targets.globals),
		resources:   accumulator.Globals(e.targets.resources),
		refs:        accumulator.Refs(e.targets.refs),
		refElements: accumulator.RefElements(e.targets.refElements),
	}
	if e.targets.character {
		if value, ok := accumulator.Value("CHARANUM"); ok {
			e.result.characterCount = value
		}
	}
}

func neutralStructuredReturnValue(plan flowcall.StructuredReturnPlan, f flowir.Function, env flowvalue.Env) (flowvalue.Value, bool) {
	if !plan.Valid {
		return flowvalue.Value{}, false
	}
	value := flowvalue.Value{}
	found := false
	add := func(current flowvalue.Value) bool {
		if !current.Tracked() {
			return false
		}
		if !found {
			value, found = current, true
			return true
		}
		value = flowvalue.JoinValue(value, current)
		return value.Tracked()
	}
	if plan.IncludeDefault && !add(functionDefaultReturn(f)) {
		return flowvalue.Value{}, false
	}
	for _, ref := range plan.Returns {
		if !add(floweval.EvalAbstractID(ref.Arena, ref.ID, env)) {
			return flowvalue.Value{}, false
		}
	}
	if !found || value.Kind == flowvalue.StringValue && !f.StringReturn ||
		value.Kind == flowvalue.IntervalValue && f.StringReturn {
		return flowvalue.Value{}, false
	}
	return value, true
}

func (v *summaryReturnValues) Add(value flowvalue.Value) {
	if !value.Tracked() {
		v.valid = false
		return
	}
	if !v.found {
		v.structured, v.found = value, true
		return
	}
	v.structured = flowvalue.JoinValue(v.structured, value)
	if !v.structured.Tracked() {
		v.valid = false
	}
}

type summaryPostFact struct {
	value flowvalue.Value
	valid bool
}

type summaryPostAccumulator struct {
	paths int
	facts map[string]summaryPostFact
}

func (a *summaryPostAccumulator) Add(state flowvalue.Env, targets summaryPostValueTargets) {
	first := a.paths == 0
	a.paths++
	add := func(name string) {
		fact := a.facts[name]
		if !first && !fact.valid {
			return
		}
		value, ok := state[name]
		if !ok || !value.Tracked() {
			a.Set(name, summaryPostFact{})
			return
		}
		if first {
			a.Set(name, summaryPostFact{value: value, valid: true})
			return
		}
		fact.value = flowvalue.JoinValue(fact.value, value)
		fact.valid = fact.value.Tracked()
		a.Set(name, fact)
	}
	for name := range targets.refs {
		add(name)
	}
	for name := range targets.refElements {
		add(name)
	}
	for name := range targets.globals {
		add(name)
	}
	for name := range targets.resources {
		add(name)
	}
	if targets.character {
		add("CHARANUM")
	}
}

func (a *summaryPostAccumulator) Set(name string, fact summaryPostFact) {
	if a.facts == nil {
		a.facts = make(map[string]summaryPostFact)
	}
	a.facts[name] = fact
}

func (a summaryPostAccumulator) Value(name string) (flowvalue.Value, bool) {
	fact, ok := a.facts[name]
	return fact.value, ok && fact.valid && fact.value.Tracked()
}

func (a summaryPostAccumulator) Globals(targets map[string]bool) map[string]flowvalue.Value {
	var values map[string]flowvalue.Value
	for name := range targets {
		if value, ok := a.Value(name); ok {
			if values == nil {
				values = make(map[string]flowvalue.Value)
			}
			values[name] = value
		}
	}
	return values
}

func (a summaryPostAccumulator) Refs(targets map[string]int) map[int]flowvalue.Value {
	var values map[int]flowvalue.Value
	for name, index := range targets {
		if value, ok := a.Value(name); ok {
			if values == nil {
				values = make(map[int]flowvalue.Value)
			}
			values[index] = value
		}
	}
	return values
}

func (a summaryPostAccumulator) RefElements(targets map[string]refElementTarget) map[int]map[string]flowvalue.Value {
	var values map[int]map[string]flowvalue.Value
	for name, target := range targets {
		if value, ok := a.Value(name); ok {
			if values == nil {
				values = make(map[int]map[string]flowvalue.Value)
			}
			if values[target.index] == nil {
				values[target.index] = make(map[string]flowvalue.Value)
			}
			values[target.index][target.suffix] = value
		}
	}
	return values
}

func (e *summaryFlowExecution) Transfer(node flowcall.SummaryControlFlowNode, in flowvalue.Env) flowvalue.Env {
	return e.TransferAt(-1, node, in)
}

func (e *summaryFlowExecution) TransferAt(at int, node flowcall.SummaryControlFlowNode, in flowvalue.Env) flowvalue.Env {
	out, _ := e.ExecuteAt(at, node, in)
	return out
}

func (e *summaryFlowExecution) ExecuteAt(at int, node flowcall.SummaryControlFlowNode, in flowvalue.Env) (flowvalue.Env, execution.Outcome) {
	control := e.SourceCompletion(at, node)
	if node.Source < 0 || int(node.Source) >= e.source.LineCount() {
		return in, control
	}
	ir := e.source.Line(int(node.Source))
	if in != nil && summaryTransferIsInert(ir, e.invocations[ir.Location()], in) {
		// Published summary states are immutable; refinements and joins allocate before edits.
		return in, control
	}
	view := e.InvocationView(at, node)
	var selected *int
	if ir.Statement().Command == "CASE" && floweval.StatementHasStateMutation(ir) {
		if value, known := floweval.LiteralCaseSelection(e.source, int(node.Source)); known {
			selected = &value
		}
	}
	out, outcome := floweval.TransferPrepared(execution.Compile(ir), ir, in, e.effects, view.evaluated, view.hadInvocations, ir.MetadataEvaluatedCallNames(), true, selected, e.semanticPlan.source.NamePolicy)
	outcome.Control = control.Control
	if outcome.Completion == pkexpr.CompletionNormal && control.Completion == pkexpr.CompletionNoReturn {
		outcome.Completion = control.Completion
	}
	return out, outcome
}

func (e *summaryFlowExecution) SourceCompletion(at int, node flowcall.SummaryControlFlowNode) execution.Outcome {
	all := e.NodeInvocations(at, node)
	if node.Source < 0 || int(node.Source) >= e.source.LineCount() {
		return summaryFlowCompletion(node, all, e.nonReturning)
	}
	if !floweval.SummaryPrintEvaluationIsCertain(e.flow, e.source, at) ||
		e.source.Line(int(node.Source)).Statement().Command == "DATAFORM" && !floweval.SummaryDataFormIsSoleEntry(e.flow, e.source, at) {
		return summaryFlowCompletion(node, nil, e.nonReturning, e.source.Line(int(node.Source)))
	}
	return summaryFlowCompletion(node, all, e.nonReturning, e.source.Line(int(node.Source)))
}

func (e *summaryFlowExecution) NodeInvocations(at int, node flowcall.SummaryControlFlowNode) []flowcall.SummaryInvocation {
	if at >= 0 && e.semanticPlan.invocationViews != nil {
		return e.semanticPlan.invocationViews[at].node
	}
	return floweval.SummaryNodeInvocations(node, e.source, e.invocations)
}

func (e *summaryFlowExecution) InvocationView(at int, node flowcall.SummaryControlFlowNode) summaryInvocationViews {
	if at >= 0 && e.semanticPlan.invocationViews != nil {
		return e.semanticPlan.invocationViews[at]
	}
	all := e.NodeInvocations(at, node)
	view := summaryInvocationViews{node: all, evaluated: all, hadInvocations: len(all) != 0}
	if node.Source < 0 || int(node.Source) >= e.source.LineCount() {
		return view
	}
	ir := e.source.Line(int(node.Source))
	view.evaluated = floweval.EvaluatedSummaryInvocations(ir, all)
	view.hadInvocations = view.hadInvocations || floweval.SummaryInvocationsAllDead(ir, e.invocations[ir.Location()])
	return view
}

func (e *summaryFlowExecution) Propagate(at int, out flowvalue.Env) {
	for edge := 0; edge < e.flow.Edges[at].Len(); edge++ {
		next := e.flow.Edges[at].At(edge)
		candidate, feasible := refineSummaryEdge(e.flow, e.source, at, next, out)
		if !feasible {
			continue
		}
		if e.states[next] != nil {
			if !flowvalue.JoinEnvChanges(e.states[next], candidate) {
				continue
			}
			candidate = flowvalue.JoinEnv(e.states[next], candidate)
			if flowvalue.EqualEnv(e.states[next], candidate) {
				continue
			}
		}
		if e.states[next] != nil {
			candidate = e.widening.Env(next, e.states[next], candidate)
		}
		e.states[next] = candidate
		e.work = append(e.work, next)
	}
}

func summaryFlowCompletion(
	node flowcall.SummaryControlFlowNode,
	invocations []flowcall.SummaryInvocation,
	nonReturning func(string) bool,
	source ...flowir.Statement,
) execution.Outcome {
	outcome := execution.Outcome{Completion: pkexpr.CompletionNormal}
	if node.Returns {
		outcome.Control = execution.Return
	}
	for _, invocation := range invocations {
		if invocation.Optional && !invocation.DefinitelyPresent || len(source) != 0 && !floweval.InvocationMustEvaluate(source[0], invocation, invocations) {
			continue
		}
		if invocation.Tail {
			if invocation.Target == "" || !nonReturning(invocation.Target) {
				outcome.Control, outcome.Completion = execution.Return, pkexpr.CompletionNormal
			} else {
				outcome.Control, outcome.Completion = execution.Transfer, pkexpr.CompletionNoReturn
			}
			return outcome
		}
		if invocation.Target != "" && nonReturning(invocation.Target) {
			outcome.Control, outcome.Completion = execution.Transfer, pkexpr.CompletionNoReturn
			return outcome
		}
	}
	return outcome
}

func refineSummaryEdge(
	flow flowcall.SummaryControlFlow,
	source flowir.Source,
	at, next int,
	in flowvalue.Env,
) (flowvalue.Env, bool) {
	if at+1 >= len(flow.Nodes) {
		return in, true
	}
	node := flow.Nodes[at]
	if node.Source < 0 || int(node.Source) >= source.LineCount() {
		return in, true
	}
	ir := source.Line(int(node.Source))
	switch execution.Compile(ir).Operation {
	case contracts.OpFor:
		return floweval.RefineForEdgeIR(in, ir, next == at+1)
	case contracts.OpCondition, contracts.OpWhile, contracts.OpRepeat:
		operand := ir.CachedExpression()
		if operand.Parsed {
			return floweval.RefineConditionID(in, operand.Arena, operand.Expression, next == at+1)
		}
	}
	return in, true
}

func postValueTargets(
	summary flowcall.Summary,
	context summaryContext,
	globals map[string]flowir.GlobalDecl,
	includeKnownRefs bool,
) (
	map[string]int,
	map[string]refElementTarget,
	map[string]bool,
) {
	refs, refElements := postRefValueTargets(summary, context, includeKnownRefs)
	return refs, refElements, postGlobalValueTargets(summary, globals, context.namePolicy)
}

func postRefValueTargets(
	summary flowcall.Summary,
	context summaryContext,
	includeKnownRefs bool,
) (map[string]int, map[string]refElementTarget) {
	refs := map[string]int{}
	refElements := map[string]refElementTarget{}
	for i, name := range context.function.ParamNames {
		if i >= len(context.function.ParamRefs) || !context.function.ParamRefs[i] {
			continue
		}
		if summary.RefWhole[i] {
			if _, known := summary.RefValues[i]; includeKnownRefs || !known {
				refs[flowir.StateName(context.namePolicy, pkpolicy.NameVariables, name)] = i
			}
		}
		for suffix := range summary.RefElements[i] {
			refElements["$ARRAY:"+flowir.StateName(context.namePolicy, pkpolicy.NameVariables, name)+suffix] = refElementTarget{i, suffix}
		}
	}
	return refs, refElements
}

func postGlobalValueTargets(
	summary flowcall.Summary,
	globals map[string]flowir.GlobalDecl,
	policy pkpolicy.NamePolicy,
) map[string]bool {
	globalKeys := map[string]bool{}
	for name := range summary.Globals {
		if exactGlobal(globals, name) {
			globalKeys[name] = true
		}
	}
	for name := range summary.GlobalElements {
		base := globalElementBase(name)
		_, character := pkexpr.RuntimeCharacterVariableRankWithPolicy(base, policy)
		system, systemKnown := contracts.SystemVariable(base)
		systemGlobal := systemKnown && system.Modeled && system.Writable && system.Storage == contracts.VariableGlobal && (base == "COUNT" || base == "TARGET")
		if exactGlobal(globals, base) || character || systemGlobal {
			globalKeys[name] = true
			if systemGlobal && system.Rank == 1 && name == "$ARRAY:"+base+":0" {
				globalKeys[base] = true
			}
		}
	}
	return globalKeys
}

func summaryResourcePostTargets(ir flowir.Statement, profiles ...pkvalue.EngineProfile) map[string]bool {
	targets := map[string]bool{}
	if family, operation := floweval.ResourceOperation(ir.Statement().Command); resourceSummaryOperation(ir.Statement().Command, operation) {
		operand, ok := ir.CachedOperands().At(0)
		if target, valid := summaryResourceOperandTarget(family, operand, ok, profiles...); valid {
			targets[target] = true
			if flowir.Key(ir.Statement().Command) == "SPRITEANIMECREATE" {
				targets[floweval.SpriteAnimeStateKey(target)] = true
			}
		}
		return targets
	}
	assignment, ok := ir.CachedAssignment()
	if !ok || !assignment.Value.Parsed {
		return targets
	}
	node, ok := assignment.Value.Node()
	if !ok || node.Kind != model.ExprCall || node.Count == 0 {
		return targets
	}
	command := flowir.Key(assignment.Value.Arena.SymbolValue(node.Symbol()))
	family, operation := floweval.ResourceOperation(command)
	if !resourceSummaryOperation(command, operation) {
		return targets
	}
	operand := flowir.OperandIR{Arena: assignment.Value.Arena, Expression: assignment.Value.Arena.ArgumentAt(int(node.Left)), Parsed: true}
	if target, valid := summaryResourceOperandTarget(family, operand, true, profiles...); valid {
		targets[target] = true
		if command == "SPRITEANIMECREATE" {
			targets[floweval.SpriteAnimeStateKey(target)] = true
		}
	}
	return targets
}

func resourceSummaryOperation(command string, operation contracts.BuiltinResourceOperation) bool {
	return flowir.Key(command) != "SPRITECREATE" && flowcertificate.ResourceMutationOperation(operation)
}

func summaryResourceOperandTarget(family contracts.BuiltinResourceFamily, operand flowir.OperandIR, ok bool, profiles ...pkvalue.EngineProfile) (string, bool) {
	if !ok || !flowproof.LiteralResourceOperand(family, operand) {
		return "", false
	}
	value := floweval.EvalAbstractID(operand.Arena, operand.Expression, nil)
	profile := pkvalue.EngineCommon
	if len(profiles) != 0 {
		profile = profiles[0]
	}
	return floweval.ResourceStateKeyValueForProfile(family, value, profile)
}

func exactGlobal(globals map[string]flowir.GlobalDecl, name string) bool {
	global, ok := globals[name]
	return ok && global.Known && global.Count == 1
}

func globalElementBase(name string) string {
	base := strings.TrimPrefix(name, "$ARRAY:")
	if before, _, ok := strings.Cut(base, ":"); ok {
		return before
	}
	return base
}

func joinFunctionPostValues(
	flow flowcall.SummaryControlFlow,
	states []flowvalue.Env,
	refs map[string]int,
	refElements map[string]refElementTarget,
	globalKeys map[string]bool,
	resources map[string]bool,
) functionPostValues {
	return joinFunctionPostValuesFromStates(functionReturnStates(flow, states), refs, refElements, globalKeys, resources)
}

func joinFunctionPostValuesFromStates(
	returns []flowvalue.Env,
	refs map[string]int,
	refElements map[string]refElementTarget,
	globalKeys map[string]bool,
	resources map[string]bool,
) functionPostValues {
	if len(returns) == 0 {
		return functionPostValues{}
	}
	joiner := returnStateJoiner{states: returns}
	return functionPostValues{
		globals:     joinedGlobalPostValues(joiner, globalKeys),
		resources:   joinedGlobalPostValues(joiner, resources),
		refs:        joinedRefPostValues(joiner, refs),
		refElements: joinedRefElementPostValues(joiner, refElements),
	}
}

func functionReturnStates(flow flowcall.SummaryControlFlow, states []flowvalue.Env) []flowvalue.Env {
	var returns []flowvalue.Env
	exit := len(flow.Nodes) - 1
	if states[exit] != nil {
		returns = append(returns, states[exit])
	}
	for i, node := range flow.Nodes[:exit] {
		if node.Returns && states[i] != nil {
			returns = append(returns, states[i])
		}
	}
	return returns
}

type returnStateJoiner struct {
	states []flowvalue.Env
}

func (j returnStateJoiner) Value(name string) (flowvalue.Value, bool) {
	value, ok := j.states[0][name]
	if !ok || !value.Tracked() {
		return flowvalue.Value{}, false
	}
	for _, state := range j.states[1:] {
		current, exists := state[name]
		if !exists {
			return flowvalue.Value{}, false
		}
		value = flowvalue.JoinValue(value, current)
		if !value.Tracked() {
			return flowvalue.Value{}, false
		}
	}
	return value, true
}

func joinedRefPostValues(joiner returnStateJoiner, refs map[string]int) map[int]flowvalue.Value {
	var values map[int]flowvalue.Value
	for name, index := range refs {
		if value, ok := joiner.Value(name); ok {
			if values == nil {
				values = map[int]flowvalue.Value{}
			}
			values[index] = value
		}
	}
	return values
}

func joinedRefElementPostValues(
	joiner returnStateJoiner,
	targets map[string]refElementTarget,
) map[int]map[string]flowvalue.Value {
	var values map[int]map[string]flowvalue.Value
	for name, target := range targets {
		if value, ok := joiner.Value(name); ok {
			if values == nil {
				values = map[int]map[string]flowvalue.Value{}
			}
			if values[target.index] == nil {
				values[target.index] = map[string]flowvalue.Value{}
			}
			values[target.index][target.suffix] = value
		}
	}
	return values
}

func joinedGlobalPostValues(
	joiner returnStateJoiner,
	targets map[string]bool,
) map[string]flowvalue.Value {
	var values map[string]flowvalue.Value
	for name := range targets {
		if value, ok := joiner.Value(name); ok {
			if values == nil {
				values = map[string]flowvalue.Value{}
			}
			values[name] = value
		}
	}
	return values
}
