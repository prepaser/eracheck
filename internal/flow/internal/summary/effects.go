package summary

import (
	graph2 "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"maps"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	proofloop "github.com/prepaser/eracheck/internal/proofkernel/loop"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/stagemetrics"
)

func dynamicMethodInvocation(
	summaries map[string]flowcall.Summary,
	target string,
	args []string,
	actuals []flowir.ActualIR,
	optional, tail, builtinFallback bool,
	policies ...pkpolicy.NamePolicy,
) (flowcall.SummaryInvocation, bool) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	name := flowir.FunctionReferenceName(policy, target)
	if name != "GETMETH" && name != "GETMETHS" {
		return flowcall.SummaryInvocation{}, false
	}
	if _, direct := summaries[name]; direct && !builtinFallback {
		return flowcall.SummaryInvocation{}, false
	}
	if len(args) != 0 {
		raw := strings.TrimSpace(args[0])
		if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
			selected := model.DecodeStringLiteral(raw[1 : len(raw)-1])
			selected, known := policy.NormalizeLiteral(pkpolicy.NameFunctions, selected)
			if known {
				if _, ok := summaries[selected]; ok && (!builtinFallback || selected != name) {
					stateArgs := args[min(2, len(args)):]
					stateActuals := actuals[min(2, len(actuals)):]
					invocation := flowcall.InvocationWithActuals(selected, stateArgs, stateActuals, optional, tail)
					invocation.SourceTarget = name
					invocation.SourceArgs = append([]string(nil), args...)
					invocation.SourceActuals = append([]flowir.ActualIR(nil), actuals...)
					return invocation, true
				}
			}
		}
	}
	invocation := flowcall.InvocationWithActuals(name, args, actuals, optional, tail)
	invocation.BuiltinEffect = contracts.EffectAll
	return invocation, true
}

type summaryContext struct {
	function     flowir.Function
	locals       map[string]bool
	namePolicy   pkpolicy.NamePolicy
	syntaxPolicy pkpolicy.SyntaxPolicy
	engine       string
}

type FunctionSummaryBase struct {
	summaries           map[string]flowcall.Summary
	contexts            map[string]summaryContext
	plans               *functionSummaryPlanConfig
	catalog             proofsource.CharacterCatalog
	metrics             *flowreport.Metrics
	stageTimer          *stagemetrics.Collector
	returnRegionPlans   *map[string]*flowproof.ReturnRegionPlan
	returnRegionGates   *map[string]proofloop.ReturnRegionsGate
	namePolicy          pkpolicy.NamePolicy
	syntaxPolicy        pkpolicy.SyntaxPolicy
	verificationContext *graph2.Context
	engine              string
}

type functionSummaryPreparation struct {
	summaries         map[string]flowcall.Summary
	graph             map[string][]flowcall.SummaryInvocation
	components        [][]string
	capabilityTargets map[string]bool
}

type FunctionSummarySolveOptions struct {
	Available      map[string]bool             `json:"-"`
	ClosedWorld    bool                        `json:"-"`
	Previous       map[string]flowcall.Summary `json:"-"`
	Changed        map[string]bool             `json:"-"`
	RawFormTargets map[string]bool             `json:"-"`
}

type functionSummaryPreparationInput struct {
	calls          []flowcall.Call
	expressions    []flowcall.ExprRef
	forms          []flowcall.FormRef
	activeBuiltins map[string]bool
	previous       map[string]flowcall.Summary
	changed        map[string]bool
	rawFormTargets map[string]bool
}

func cloneValueMap(source map[string]flowvalue.Value) map[string]flowvalue.Value {
	if len(source) == 0 {
		return nil
	}
	out := make(map[string]flowvalue.Value, len(source))
	maps.Copy(out, source)
	return out
}

func cloneIntValues(source map[int]flowvalue.Value) map[int]flowvalue.Value {
	if len(source) == 0 {
		return nil
	}
	out := make(map[int]flowvalue.Value, len(source))
	maps.Copy(out, source)
	return out
}

func cloneNestedValues(source map[int]map[string]flowvalue.Value) map[int]map[string]flowvalue.Value {
	if len(source) == 0 {
		return nil
	}
	out := make(map[int]map[string]flowvalue.Value, len(source))
	for index, values := range source {
		out[index] = cloneValueMap(values)
	}
	return out
}

func NewFunctionSummaryBase(
	bodies map[string]flowir.Body,
	functions map[string]flowir.Function,
	globals map[string]flowir.GlobalDecl,
	policies ...pkpolicy.NamePolicy,
) FunctionSummaryBase {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	summaries := make(map[string]flowcall.Summary, len(bodies))
	contexts := make(map[string]summaryContext, len(bodies))
	for name, body := range bodies {
		f := functions[name]
		context := summaryContext{function: f, locals: functionLocalNames(body, f), namePolicy: policy}
		contexts[name] = context
		summaries[name] = newSparseFunctionSummary()
	}
	return FunctionSummaryBase{summaries: summaries, contexts: contexts}
}

func (base FunctionSummaryBase) WithPlans(plans *functionSummaryPlanConfig) FunctionSummaryBase {
	base.plans = plans
	return base
}

func (base FunctionSummaryBase) WithCharacterCatalog(catalog proofsource.CharacterCatalog) FunctionSummaryBase {
	base.catalog = catalog
	return base
}

func (base FunctionSummaryBase) WithVerificationContext(context *graph2.Context) FunctionSummaryBase {
	base.verificationContext = context
	return base
}

func (base FunctionSummaryBase) WithEngine(engine string) FunctionSummaryBase {
	base.engine = engine
	for name, context := range base.contexts {
		context.engine = engine
		base.contexts[name] = context
	}
	return base
}

func (base FunctionSummaryBase) WithNamePolicy(policy pkpolicy.NamePolicy) FunctionSummaryBase {
	base.namePolicy = policy
	return base
}

func (base FunctionSummaryBase) WithSyntaxPolicy(policy pkpolicy.SyntaxPolicy) FunctionSummaryBase {
	base.syntaxPolicy = policy
	for name, context := range base.contexts {
		context.syntaxPolicy = policy
		base.contexts[name] = context
	}
	return base
}

func (base FunctionSummaryBase) WithMetrics(metrics *flowreport.Metrics) FunctionSummaryBase {
	base.metrics = metrics
	return base
}

func (base FunctionSummaryBase) WithStageTimer(timer *stagemetrics.Collector) FunctionSummaryBase {
	base.stageTimer = timer
	return base
}

func (base FunctionSummaryBase) WithReturnRegions(plans *map[string]*flowproof.ReturnRegionPlan, gates *map[string]proofloop.ReturnRegionsGate) FunctionSummaryBase {
	base.returnRegionPlans = plans
	base.returnRegionGates = gates
	return base
}

func (base FunctionSummaryBase) Solve(
	bodies map[string]flowir.Body,
	globals map[string]flowir.GlobalDecl,
	calls []flowcall.Call,
	expressions []flowcall.ExprRef,
	forms []flowcall.FormRef,
	activeBuiltins map[string]bool,
	config FunctionSummarySolveOptions,
) map[string]flowcall.Summary {
	fixed := base.Prepare(globals, functionSummaryPreparationInput{
		calls: calls, expressions: expressions, forms: forms, activeBuiltins: activeBuiltins,
		previous: config.Previous, changed: config.Changed, rawFormTargets: config.RawFormTargets,
	})
	invocations := ResolvedSummaryInvocations(calls, expressions, fixed.summaries, base.namePolicy)
	if base.plans != nil {
		newFunctionSummarySCCSolver(functionSummarySolverInput{
			config: base.plans, bodies: bodies, contexts: base.contexts, globals: globals,
			summaries: fixed.summaries, graph: fixed.graph, invocations: invocations,
			available: config.Available, closedWorld: config.ClosedWorld, catalog: base.catalog,
			metrics: base.metrics, capabilityTargets: fixed.capabilityTargets,
			stageTimer:        base.stageTimer,
			returnRegionPlans: base.returnRegionPlans, returnRegionGates: base.returnRegionGates,
			namePolicy:          base.namePolicy,
			syntaxPolicy:        base.syntaxPolicy,
			verificationContext: base.verificationContext,
		}).Solve(fixed.components)
	}
	return fixed.summaries
}

func (base FunctionSummaryBase) Prepare(
	globals map[string]flowir.GlobalDecl,
	input functionSummaryPreparationInput,
) functionSummaryPreparation {
	calls, expressions, forms := input.calls, input.expressions, input.forms
	activeBuiltins, previous, changed := input.activeBuiltins, input.previous, input.changed
	summaries := base.SummaryCopies(previous)
	graph := summaryCallGraph(summaries, calls, expressions, activeBuiltins, base.namePolicy)
	capabilityTargets := make(map[string]bool)
	for target := range input.rawFormTargets {
		if _, exists := summaries[target]; exists {
			capabilityTargets[target] = true
		}
	}
	for name, context := range base.contexts {
		for index := range context.function.ParamNames {
			if formalGlobalName(context.function, index, globals, context.namePolicy) != "" {
				capabilityTargets[name] = true
				break
			}
		}
	}
	for _, expression := range expressions {
		target := flowir.FunctionReferenceName(base.namePolicy, expression.Target)
		if _, ok := summaries[target]; ok {
			capabilityTargets[target] = true
		}
	}
	if previous != nil {
		changed = maps.Clone(changed)
		if changed == nil {
			changed = make(map[string]bool)
		}
		for name := range requestedSummaryCapabilities(graph, summaries, capabilityTargets) {
			if summaries[name].Capability == nil {
				changed[name] = true
			}
		}
	}
	affected := affectedSummaryFunctions(graph, changed, base.namePolicy)
	if previous != nil {
		base.ResetAffectedSummaries(summaries, affected)
	}
	active := func(owner string) bool {
		return previous == nil || affected[flowir.StateName(base.namePolicy, pkpolicy.NameFunctions, owner)]
	}
	var deadTails map[string]flowir.Location
	if base.plans != nil {
		deadTails = base.plans.deadTails
	}
	deadCalls, deadExpressions := summaryDeadCallLocationsForOwners(
		base.plans,
		floweval.SummaryDeadAnalysisOwners(summaries, calls, expressions, forms, deadTails, base.namePolicy),
	)
	markUnknownSummaryInvocationsForEngine(
		summaries, calls, expressions, forms, activeBuiltins, active,
		deadTails, deadCalls, deadExpressions, base.engine, base.namePolicy,
	)
	components := stronglyConnectedFunctions(graph, summaries)
	activeComponents := activeSummaryComponents(components, affected, previous != nil)
	return functionSummaryPreparation{
		summaries: summaries, graph: graph, components: activeComponents, capabilityTargets: capabilityTargets,
	}
}

func (base FunctionSummaryBase) SummaryCopies(previous map[string]flowcall.Summary) map[string]flowcall.Summary {
	if previous != nil {
		return maps.Clone(previous)
	}
	summaries := make(map[string]flowcall.Summary, len(base.summaries))
	for name, summary := range base.summaries {
		summaries[name] = cloneFunctionSummary(summary)
	}
	return summaries
}

func (base FunctionSummaryBase) ResetAffectedSummaries(summaries map[string]flowcall.Summary, affected map[string]bool) {
	for name := range affected {
		summaries[name] = cloneFunctionSummary(base.summaries[name])
	}
}

func activeSummaryComponents(components [][]string, affected map[string]bool, incremental bool) [][]string {
	active := components[:0]
	for _, component := range components {
		if incremental && !componentAffected(component, affected) {
			continue
		}
		active = append(active, component)
	}
	return active
}

func markUnknownSummaryInvocationsForEngine(
	summaries map[string]flowcall.Summary,
	calls []flowcall.Call,
	expressions []flowcall.ExprRef,
	forms []flowcall.FormRef,
	activeBuiltins map[string]bool,
	active func(string) bool,
	deadTails map[string]flowir.Location,
	dead map[flowir.Location]bool,
	deadExpressions map[flowir.Location]map[string]bool,
	engine string,
	policies ...pkpolicy.NamePolicy,
) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	for _, current := range calls {
		if dead[current.At] || floweval.SummaryInputIsDead(deadTails, current.Fn, current.At) {
			continue
		}
		markUnknownSummaryInvocationForEngine(summaries, current.Fn, current.Target, contracts.BuiltinCommand, activeBuiltins, active, engine, policy)
	}
	for _, ref := range expressions {
		if dead[ref.At] || floweval.SummaryInputIsDead(deadTails, ref.Fn, ref.At) ||
			deadExpressions[ref.At][flowir.FunctionReferenceName(policy, ref.Target)] {
			continue
		}
		name := flowir.FunctionReferenceName(policy, ref.Target)
		if name == "GETNUM" || name == "ERDNAME" {
			continue
		}
		if ref.Certain {
			if dynamicNamedVariableSetter(flowir.FunctionReferenceName(policy, ref.Target)) {
				continue
			}
			builtins := activeBuiltins
			if ref.BuiltinFallback {
				builtins = map[string]bool{name: true}
			}
			markUnknownSummaryInvocationForEngine(summaries, ref.Fn, ref.Target, contracts.BuiltinMethod, builtins, active, engine, policy)
		} else {
			markUnknownSummaryFunction(summaries, ref.Fn, active, policy)
		}
	}
	markUnknownFormSummaries(summaries, calls, forms, active, deadTails, dead, policy)
}

func markUnknownSummaryInvocationForEngine(
	summaries map[string]flowcall.Summary,
	owner, target string,
	kind contracts.BuiltinKind,
	activeBuiltins map[string]bool,
	active func(string) bool,
	engine string,
	policies ...pkpolicy.NamePolicy,
) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	owner, target = flowir.StateName(policy, pkpolicy.NameFunctions, owner), flowir.FunctionReferenceName(policy, target)
	summary, ok := summaries[owner]
	if !ok || !active(owner) {
		return
	}
	_, userDefined := summaries[target]
	if builtin, ok := flowir.LookupBuiltinSpec(target); ok &&
		(activeBuiltins[target] || kind == contracts.BuiltinMethod && (summaryResourceBuiltin(builtin) || !userDefined)) {
		if builtin.Kind&kind == 0 || builtinSupport(builtin, kind) != contracts.BuiltinModeled ||
			!flowir.BuiltinSemanticsAvailableForKind(builtin, engine, kind) {
			flowcall.SummaryMarkUnknown(&summary)
		} else {
			mergeBuiltinEffect(&summary, builtin)
			if dynamicNamedVariableSetter(target) {
				flowcall.SummaryMarkUnknownMutableWrite(&summary)
			}
		}
		summaries[owner] = summary
		return
	}
	if _, ok := summaries[target]; !ok {
		flowcall.SummaryMarkUnknown(&summary)
		summaries[owner] = summary
	}
}

func builtinSupport(spec contracts.BuiltinSpec, kind contracts.BuiltinKind) contracts.BuiltinSupport {
	if kind == contracts.BuiltinCommand {
		return spec.CommandSupport
	}
	return spec.MethodSupport
}

func markUnknownFormSummaries(
	summaries map[string]flowcall.Summary,
	calls []flowcall.Call,
	forms []flowcall.FormRef,
	active func(string) bool,
	deadTails map[string]flowir.Location,
	dead map[flowir.Location]bool,
	policies ...pkpolicy.NamePolicy,
) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	locations := make(map[flowir.Location]bool, len(forms))
	for _, ref := range forms {
		if dead[ref.At] || floweval.SummaryInputIsDead(deadTails, ref.Fn, ref.At) {
			continue
		}
		locations[ref.At] = true
	}
	for _, current := range calls {
		if floweval.SummaryInputIsDead(deadTails, current.Fn, current.At) {
			continue
		}
		delete(locations, current.At)
	}
	for _, ref := range forms {
		if floweval.SummaryInputIsDead(deadTails, ref.Fn, ref.At) {
			continue
		}
		if locations[ref.At] {
			markUnknownSummaryFunction(summaries, ref.Fn, active, policy)
		}
	}
}

func markUnknownSummaryFunction(summaries map[string]flowcall.Summary, name string, active func(string) bool, policies ...pkpolicy.NamePolicy) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	name = flowir.StateName(policy, pkpolicy.NameFunctions, name)
	if summary, ok := summaries[name]; ok && active(name) {
		flowcall.SummaryMarkUnknown(&summary)
		summaries[name] = summary
	}
}

func summaryResourceBuiltin(spec contracts.BuiltinSpec) bool {
	return spec.MethodSupport == contracts.BuiltinModeled && flowcertificate.ResourceMutationOperation(spec.ResourceOperation)
}

func affectedSummaryFunctions(graph map[string][]flowcall.SummaryInvocation, changed map[string]bool, policies ...pkpolicy.NamePolicy) map[string]bool {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	return flowgraph.ReverseClosure(graph, changed, func(invocation flowcall.SummaryInvocation) string {
		return invocation.Target
	}, func(name string) string { return flowir.StateName(policy, pkpolicy.NameFunctions, name) })
}

func componentAffected(component []string, affected map[string]bool) bool {
	for _, name := range component {
		if affected[name] {
			return true
		}
	}
	return false
}

func summaryCallGraph(
	summaries map[string]flowcall.Summary,
	calls []flowcall.Call,
	expressions []flowcall.ExprRef,
	activeBuiltins map[string]bool,
	policies ...pkpolicy.NamePolicy,
) map[string][]flowcall.SummaryInvocation {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	graph := make(map[string][]flowcall.SummaryInvocation, len(summaries))
	for _, current := range calls {
		target := flowir.FunctionReferenceName(policy, current.Target)
		invocation := flowcall.InvocationForCall(current, target, policy)
		if dynamic, ok := dynamicMethodInvocation(summaries, current.Target, current.Args, current.Actuals, current.Optional,
			strings.Contains(current.Op, "JUMP"), false, policy); ok {
			invocation = dynamic
		}
		invocation.At = current.At
		appendSummaryCallGraphInvocation(
			graph, summaries, activeBuiltins, current.Fn, invocation.Target, invocation,
			policy,
		)
	}
	for _, ref := range expressions {
		if ref.Certain {
			target := flowir.FunctionReferenceName(policy, ref.Target)
			if ref.BuiltinFallback && target != "GETMETH" && target != "GETMETHS" {
				continue
			}
			invocation := flowcall.InvocationWithActuals(target, ref.Args, ref.Actuals, false, false)
			if dynamic, ok := dynamicMethodInvocation(summaries, ref.Target, ref.Args, ref.Actuals, false, false, ref.BuiltinFallback, policy); ok {
				invocation = dynamic
			}
			if ref.BuiltinFallback && invocation.Target == target {
				continue
			}
			invocation.At = ref.At
			invocation.Statement, invocation.Site = ref.Statement, ref.Site
			appendSummaryCallGraphInvocation(
				graph, summaries, activeBuiltins, ref.Fn, invocation.Target, invocation,
				policy,
			)
		}
	}
	return graph
}

func appendSummaryCallGraphInvocation(
	graph map[string][]flowcall.SummaryInvocation,
	summaries map[string]flowcall.Summary,
	activeBuiltins map[string]bool,
	owner, target string,
	invocation flowcall.SummaryInvocation,
	policies ...pkpolicy.NamePolicy,
) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	owner, target = flowir.StateName(policy, pkpolicy.NameFunctions, owner), flowir.FunctionReferenceName(policy, target)
	if _, ok := summaries[owner]; !ok {
		return
	}
	if _, builtin := flowir.LookupBuiltinSpec(target); builtin && activeBuiltins[target] {
		return
	}
	if _, ok := summaries[target]; ok {
		graph[owner] = append(graph[owner], invocation)
	}
}

func cloneStringSet(source map[string]bool) map[string]bool {
	out := make(map[string]bool, len(source))
	maps.Copy(out, source)
	return out
}

func cloneIntSet(source map[int]bool) map[int]bool {
	out := make(map[int]bool, len(source))
	maps.Copy(out, source)
	return out
}

func cloneNestedSet(source map[int]map[string]bool) map[int]map[string]bool {
	out := make(map[int]map[string]bool, len(source))
	for index, values := range source {
		out[index] = cloneStringSet(values)
	}
	return out
}

func cloneFunctionSummary(summary flowcall.Summary) flowcall.Summary {
	summary.Globals = cloneStringSet(summary.Globals)
	summary.GlobalElements = cloneStringSet(summary.GlobalElements)
	refParams := make(map[int]bool, len(summary.RefParams))
	maps.Copy(refParams, summary.RefParams)
	summary.RefParams = refParams
	refWhole := make(map[int]bool, len(summary.RefWhole))
	maps.Copy(refWhole, summary.RefWhole)
	summary.RefWhole = refWhole
	refElements := make(map[int]map[string]bool, len(summary.RefElements))
	for index, elements := range summary.RefElements {
		refElements[index] = cloneStringSet(elements)
	}
	summary.RefElements = refElements
	refValues := make(map[int]flowvalue.Value, len(summary.RefValues))
	maps.Copy(refValues, summary.RefValues)
	summary.RefValues = refValues
	summary.RefElementValues = cloneNestedValues(summary.RefElementValues)
	summary.GlobalValues = cloneValueMap(summary.GlobalValues)
	summary.ResourceValues = cloneValueMap(summary.ResourceValues)
	summary.CertifiedPost.Refs = cloneIntSet(summary.CertifiedPost.Refs)
	summary.CertifiedPost.RefElements = cloneNestedSet(summary.CertifiedPost.RefElements)
	summary.CertifiedPost.Globals = cloneStringSet(summary.CertifiedPost.Globals)
	summary.CertifiedPost.Resources = cloneStringSet(summary.CertifiedPost.Resources)
	summary.ReturnParams = append([]string(nil), summary.ReturnParams...)
	summary.ReturnRefs = append([]bool(nil), summary.ReturnRefs...)
	summary.ParameterDefaults = append([]string(nil), summary.ParameterDefaults...)
	summary.ParameterOptional = append([]bool(nil), summary.ParameterOptional...)
	summary.ReturnDeps.Formals = append([]uint64(nil), summary.ReturnDeps.Formals...)
	summary.ReturnDeps.Globals = append([]string(nil), summary.ReturnDeps.Globals...)
	summary.ReturnDeps.GlobalElements = append([]string(nil), summary.ReturnDeps.GlobalElements...)
	return summary
}

func CompactFunctionSummaries(summaries map[string]flowcall.Summary) {
	for name, summary := range summaries {
		summary.Globals = compactStringSet(summary.Globals)
		summary.GlobalElements = compactStringSet(summary.GlobalElements)
		summary.RefParams = compactIntSet(summary.RefParams)
		summary.RefWhole = compactIntSet(summary.RefWhole)
		summary.RefElements = compactNestedStringSet(summary.RefElements)
		summary.RefValues = compactIntValues(summary.RefValues)
		summary.RefElementValues = compactNestedValues(summary.RefElementValues)
		summary.GlobalValues = compactValueMap(summary.GlobalValues)
		summary.ResourceValues = compactValueMap(summary.ResourceValues)
		summary.CertifiedPost.Refs = compactIntSet(summary.CertifiedPost.Refs)
		summary.CertifiedPost.RefElements = compactNestedStringSet(summary.CertifiedPost.RefElements)
		summary.CertifiedPost.Globals = compactStringSet(summary.CertifiedPost.Globals)
		summary.CertifiedPost.Resources = compactStringSet(summary.CertifiedPost.Resources)
		summaries[name] = summary
	}
}

func compactStringSet(values map[string]bool) map[string]bool {
	if len(values) == 0 {
		return nil
	}
	return values
}

func compactIntSet(values map[int]bool) map[int]bool {
	if len(values) == 0 {
		return nil
	}
	return values
}

func compactIntValues(values map[int]flowvalue.Value) map[int]flowvalue.Value {
	if len(values) == 0 {
		return nil
	}
	return values
}

func compactValueMap(values map[string]flowvalue.Value) map[string]flowvalue.Value {
	if len(values) == 0 {
		return nil
	}
	return values
}

func compactNestedStringSet(values map[int]map[string]bool) map[int]map[string]bool {
	for index, nested := range values {
		if len(nested) == 0 {
			delete(values, index)
		}
	}
	if len(values) == 0 {
		return nil
	}
	return values
}

func compactNestedValues(values map[int]map[string]flowvalue.Value) map[int]map[string]flowvalue.Value {
	for index, nested := range values {
		if len(nested) == 0 {
			delete(values, index)
		}
	}
	if len(values) == 0 {
		return nil
	}
	return values
}

func ResolvedSummaryInvocations(
	calls []flowcall.Call,
	expressions []flowcall.ExprRef,
	summaries map[string]flowcall.Summary,
	policies ...pkpolicy.NamePolicy,
) map[flowir.Location][]flowcall.SummaryInvocation {
	out := map[flowir.Location][]flowcall.SummaryInvocation{}
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	for _, current := range calls {
		appendResolvedSummaryCall(out, summaries, current, policies...)
	}
	for _, ref := range expressions {
		if ref.Certain {
			appendResolvedSummaryExpression(out, summaries, ref, policies...)
		} else {
			name := flowir.FunctionReferenceName(policy, ref.Target)
			if name == "GETNUM" || name == "ERDNAME" {
				continue
			}
			out[ref.At] = append(out[ref.At], flowcall.SummaryInvocation{})
		}
	}
	return out
}

func appendResolvedSummaryCall(out map[flowir.Location][]flowcall.SummaryInvocation, summaries map[string]flowcall.Summary, current flowcall.Call, policies ...pkpolicy.NamePolicy) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	target := flowir.FunctionReferenceName(policy, current.Target)
	if _, ok := summaries[target]; ok {
		out[current.At] = append(out[current.At], flowcall.InvocationForCall(current, target, policy))
		return
	}
	if invocation, ok := dynamicMethodInvocation(summaries, current.Target, current.Args, current.Actuals, current.Optional,
		strings.Contains(current.Op, "JUMP"), false, policy); ok {
		invocation.At = current.At
		out[current.At] = append(out[current.At], invocation)
		return
	}
	invocation, ok := resolvedSummaryInvocation(
		summaries, current.Target, current.Args, current.Actuals, current.Optional,
		strings.Contains(current.Op, "JUMP"), false, contracts.BuiltinCommand, policies...,
	)
	if ok {
		out[current.At] = append(out[current.At], invocation)
	}
}

func appendResolvedSummaryExpression(out map[flowir.Location][]flowcall.SummaryInvocation, summaries map[string]flowcall.Summary, ref flowcall.ExprRef, policies ...pkpolicy.NamePolicy) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	name := flowir.FunctionReferenceName(policy, ref.Target)
	if name == "GETNUM" || name == "ERDNAME" {
		return
	}
	invocation, ok := resolvedSummaryInvocation(
		summaries, ref.Target, ref.Args, ref.Actuals, false, false, ref.BuiltinFallback, contracts.BuiltinMethod,
		policies...,
	)
	if ok {
		invocation.At = ref.At
		invocation.Statement, invocation.Site = ref.Statement, ref.Site
		out[ref.At] = append(out[ref.At], invocation)
	}
}

func resolvedSummaryInvocation(
	summaries map[string]flowcall.Summary,
	target string,
	args []string,
	actuals []flowir.ActualIR,
	optional, tail, builtinFallback bool,
	kind contracts.BuiltinKind,
	policies ...pkpolicy.NamePolicy,
) (flowcall.SummaryInvocation, bool) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	target = flowir.FunctionReferenceName(policy, target)
	if _, ok := summaries[target]; ok && !builtinFallback {
		return flowcall.InvocationWithActuals(target, args, actuals, optional, tail), true
	}
	if invocation, ok := dynamicMethodInvocation(summaries, target, args, actuals, optional, tail, builtinFallback, policy); ok {
		return invocation, true
	}
	if spec, ok := flowir.LookupBuiltinSpec(target); ok && spec.Kind&kind != 0 && builtinSupport(spec, kind) == contracts.BuiltinModeled {
		if spec.Writes == 0 {
			return flowcall.SummaryInvocation{}, false
		}
		if spec.Transfer == contracts.BuiltinTransferMapGetKeys {
			invocation := flowcall.InvocationWithActuals(target, args, actuals, optional, tail)
			invocation.BuiltinEffect, invocation.BuiltinTransfer = spec.Writes, spec.Transfer
			return invocation, true
		}
		if spec.Effect == contracts.BuiltinResourceWrite {
			invocation := flowcall.InvocationWithActuals(target, args, actuals, optional, tail)
			invocation.BuiltinEffect, invocation.BuiltinTransfer = spec.Writes, spec.Transfer
			return invocation, true
		}
		if target == "HTML_SUBSTRING" && spec.Effect == contracts.BuiltinEngineWrite && spec.Transfer == contracts.BuiltinTransferResults {
			invocation := flowcall.InvocationWithActuals(target, args, actuals, optional, tail)
			invocation.BuiltinEffect, invocation.BuiltinTransfer = spec.Writes, spec.Transfer
			return invocation, true
		}
	}
	return flowcall.SummaryInvocation{Optional: optional, Tail: tail}, true
}

func summaryControlFlowFromCFG(nodes []flowcfg.Node, edges []flowgraph.EdgeSet) flowcall.SummaryControlFlow {
	flow := flowcall.SummaryControlFlow{
		Nodes: make([]flowcall.SummaryControlFlowNode, len(nodes)),
		Edges: edges,
	}
	exit := len(nodes) - 1
	for i, node := range nodes[:exit] {
		flow.Nodes[i].Source = int32(node.SourceIndex)
		op := contracts.ExecutionFor(node.Command()).Operation
		flow.Nodes[i].Returns = op == contracts.OpReturn || op == contracts.OpReturnForm
	}
	return flow
}

func summaryControlFlowFromFunction(
	nodes []flowcfg.Node,
	edges []flowgraph.EdgeSet,
	body flowir.Body,
) flowcall.SummaryControlFlow {
	flow := summaryControlFlowFromCFG(nodes, edges)
	next := 0
	for offset, line := range body.Statements(body.Source) {
		st := line.Statement()
		if st.Kind == model.StatementEmpty || st.Kind == model.StatementDirective {
			continue
		}
		if next >= len(flow.Nodes)-1 {
			break
		}
		flow.Nodes[next].Source = int32(body.Declaration + 1 + offset)
		next++
	}
	if len(flow.Nodes) > 0 {
		flow.Nodes[len(flow.Nodes)-1].Source = -1
	}
	return flow
}

func UniqueFunctionBodies(sources map[string]flowir.Source, functions map[string]flowir.Function) map[string]flowir.Body {
	bodies := map[string]flowir.Body{}
	counts := map[string]int{}
	for _, source := range sources {
		for index := 0; index < source.FunctionCount(); index++ {
			body, _ := source.Function(index)
			counts[body.Name]++
			bodies[body.Name] = flowir.Body{FunctionIR: body, Source: source}
		}
	}
	for name, count := range counts {
		f, ok := functions[name]
		if count != 1 || !ok || !f.Definite || f.Ambiguous || f.Duplicate {
			delete(bodies, name)
		}
	}
	return bodies
}

func functionLocalNames(body flowir.Body, f flowir.Function) map[string]bool {
	locals := map[string]bool{
		"LOCAL": true, "LOCALS": true, "ARG": true, "ARGS": true,
	}
	for _, name := range f.ParamNames {
		if normalized, ok := body.Source.NamePolicy.Normalize(pkpolicy.NameVariables, name); ok {
			locals[normalized] = true
		}
	}
	for _, line := range body.Statements(body.Source) {
		if name, _, _, ok := flowproof.DimDecl(line.CachedDeclaration(), nil); ok {
			if normalized, ok := body.Source.NamePolicy.Normalize(pkpolicy.NameVariables, name); ok {
				locals[normalized] = true
			}
		}
	}
	return locals
}

func formalGlobalName(function flowir.Function, index int, globals map[string]flowir.GlobalDecl, policy pkpolicy.NamePolicy) string {
	if index >= len(function.ParamNames) || index < len(function.ParamRefs) && function.ParamRefs[index] || index < len(function.ParamPrivate) && function.ParamPrivate[index] {
		return ""
	}
	name := flowir.StateName(policy, pkpolicy.NameVariables, function.ParamNames[index])
	if global, ok := globals[name]; ok && global.Known && global.Count == 1 {
		return name
	}
	if variable, ok := contracts.SystemVariable(name); ok && variable.Writable && variable.Storage != contracts.VariableLocal {
		return name
	}
	return ""
}

func collectFormalBindings(summary *flowcall.Summary, context *summaryContext, globals map[string]flowir.GlobalDecl) {
	context.locals = maps.Clone(context.locals)
	for index := range context.function.ParamNames {
		name := formalGlobalName(context.function, index, globals, context.namePolicy)
		if name == "" {
			continue
		}
		delete(context.locals, name)
		if name == "TARGET" {
			summary.TargetWrite = true
		}
		target := name
		if index < len(context.function.ParamTargets) {
			target = context.function.ParamTargets[index]
		}
		_, suffix, indexed := strings.Cut(target, ":")
		if !indexed {
			suffix = "0"
		}
		if exactFormalSuffix(suffix) {
			classifyElementWrite(summary, name, ":"+suffix, *context, globals)
		} else {
			classifyWrite(summary, name, *context, globals)
		}
	}
}

func exactFormalSuffix(suffix string) bool {
	for part := range strings.SplitSeq(suffix, ":") {
		if part == "" {
			return false
		}
		for _, digit := range part {
			if digit < '0' || digit > '9' {
				return false
			}
		}
	}
	return true
}

func newFunctionSummary() flowcall.Summary {
	summary := newSparseFunctionSummary()
	summary.Globals = map[string]bool{}
	summary.GlobalElements = map[string]bool{}
	summary.RefParams = map[int]bool{}
	summary.RefWhole = map[int]bool{}
	summary.RefElements = map[int]map[string]bool{}
	summary.RefValues = map[int]flowvalue.Value{}
	summary.RefElementValues = map[int]map[string]flowvalue.Value{}
	summary.GlobalValues = map[string]flowvalue.Value{}
	summary.CertifiedPost = flowcall.PostValueCertification{}
	return summary
}

func newSparseFunctionSummary() flowcall.Summary {
	return flowcall.Summary{MayReturn: true}
}

func exactLeafRefValues(body flowir.Body, context summaryContext) map[int]flowvalue.Value {
	refs := referenceParameterIndexes(context.function, context.namePolicy)
	if len(refs) == 0 {
		return nil
	}
	state := leafRefValueState{refs: refs, values: flowvalue.Env{}, out: map[int]flowvalue.Value{}, namePolicy: context.namePolicy}
	for _, line := range body.Statements(body.Source) {
		if !state.Consume(line) {
			return nil
		}
	}
	return state.out
}

type leafRefValueState struct {
	refs       map[string]int
	values     flowvalue.Env
	out        map[int]flowvalue.Value
	returned   bool
	namePolicy pkpolicy.NamePolicy
}

func referenceParameterIndexes(function flowir.Function, policies ...pkpolicy.NamePolicy) map[string]int {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	refs := map[string]int{}
	for i, name := range function.ParamNames {
		if i < len(function.ParamRefs) && function.ParamRefs[i] {
			refs[flowir.StateName(policy, pkpolicy.NameVariables, name)] = i
		}
	}
	return refs
}

func (state *leafRefValueState) Consume(line flowir.Statement) bool {
	st := line.Statement()
	if st.Kind == model.StatementEmpty || st.Kind == model.StatementDirective {
		return true
	}
	assignment, assigned := line.CachedAssignment()
	if state.returned || st.Kind == model.StatementLabel || !assigned {
		if st.Command == "RETURN" && !state.returned {
			state.returned = true
			return true
		}
		return false
	}
	return state.Assign(assignment)
}

func (state *leafRefValueState) Assign(assignment flowir.AssignmentIR) bool {
	if !assignment.Target.Parsed || assignment.Target.Array || assignment.Operator != "=" {
		return false
	}
	value := floweval.EvalAbstractID(assignment.Value.Arena, assignment.Value.Expression, state.values)
	if !value.Tracked() {
		return false
	}
	name := flowir.StateName(state.namePolicy, pkpolicy.NameVariables, assignment.Target.Name())
	state.values[name] = value
	if index, ok := state.refs[name]; ok {
		state.out[index] = value
	}
	return true
}

func collectDirectEffects(summary *flowcall.Summary, line flowir.Statement, context summaryContext, globals map[string]flowir.GlobalDecl) {
	collectAssignmentWrite(summary, line, context, globals)
	collectMutationWrites(summary, line, context, globals)
	collectExpressionMutationWrites(summary, line, context, globals)
	collectDirectCommandEffects(summary, line.Statement().Command, context.engine)
	collectDirectResourceExpressionEffect(summary, line, context.engine)
	collectDirectNamedSetterEffect(summary, line, globals, context.engine, context.namePolicy)
	collectNestedNamedSetterEffects(summary, line, context.namePolicy)
}

func collectExpressionMutationWrites(summary *flowcall.Summary, line flowir.Statement, context summaryContext, globals map[string]flowir.GlobalDecl) {
	if _, delta := line.CachedIncrement(); delta != 0 {
		if increment, _ := line.CachedIncrement(); increment.Parsed {
			collectIncrementTarget(summary, increment.Arena, increment.Expression, context, globals)
		}
		return
	}
	if assignment, ok := line.CachedAssignment(); ok {
		if assignment.Target.Parsed {
			collectIncrementMutation(summary, assignment.Target.Arena, assignment.Target.Expression, context, globals)
		}
		if assignment.Value.Parsed {
			collectIncrementMutation(summary, assignment.Value.Arena, assignment.Value.Expression, context, globals)
		}
		return
	}
	if expression := line.CachedExpression(); expression.Parsed {
		collectIncrementMutation(summary, expression.Arena, expression.Expression, context, globals)
		return
	}
	if evaluated, parsed := line.CachedEvaluatedOperands(); parsed {
		evaluated.Each(func(operand flowir.OperandIR) bool {
			collectIncrementMutation(summary, operand.Arena, operand.Expression, context, globals)
			return true
		})
		return
	}
	operands := line.CachedOperands()
	rawOperands := line.Statement().Operands
	if operands.Len() == 0 && strings.TrimSpace(rawOperands) != "" {
		if !strings.Contains(rawOperands, "++") && !strings.Contains(rawOperands, "--") {
			return
		}
		arena := flowir.AcquireExpressionScratch()
		defer flowir.ReleaseExpressionScratch(arena)
		cursor := flowir.NewTopLevelCursor(rawOperands)
		for {
			raw, ok := cursor.Next()
			if !ok {
				break
			}
			operand := flowir.NewOperandIRIn(arena, raw)
			if operand.Parsed {
				collectIncrementMutation(summary, operand.Arena, operand.Expression, context, globals)
			}
		}
		return
	}
	operands.Each(func(operand flowir.OperandIR) bool {
		if operand.Parsed {
			collectIncrementMutation(summary, operand.Arena, operand.Expression, context, globals)
		}
		return true
	})
}

func collectIncrementMutation(summary *flowcall.Summary, arena *flowir.Arena, id model.ExprID, context summaryContext, globals map[string]flowir.GlobalDecl) {
	if arena == nil || !arena.Contains(id) {
		return
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprUnary && floweval.IsIncrementOperator(arena.SymbolValue(node.Symbol())) {
		collectIncrementTarget(summary, arena, node.Left, context, globals)
		return
	}
	switch node.Kind {
	case model.ExprUnary:
		collectIncrementMutation(summary, arena, node.Left, context, globals)
	case model.ExprBinary:
		collectIncrementMutation(summary, arena, node.Left, context, globals)
		skipped := false
		if value, ok := flowir.EvalConstID(arena, node.Left, nil); ok {
			_, skipped = floweval.AbstractShortCircuitValue(flowvalue.Constant(value), arena.SymbolValue(node.Symbol()))
		}
		if !skipped {
			collectIncrementMutation(summary, arena, node.Right, context, globals)
		}
	case model.ExprConditional:
		collectIncrementMutation(summary, arena, node.Left, context, globals)
		if value, ok := floweval.EvalConstConditionID(arena, node.Left, nil); ok {
			if value != 0 {
				collectIncrementMutation(summary, arena, node.Right, context, globals)
			} else {
				collectIncrementMutation(summary, arena, node.Third, context, globals)
			}
		} else {
			collectIncrementMutation(summary, arena, node.Right, context, globals)
			collectIncrementMutation(summary, arena, node.Third, context, globals)
		}
	case model.ExprArray, model.ExprCall:
		for index := range int(node.Count) {
			collectIncrementMutation(summary, arena, arena.ArgumentAt(int(node.Left)+index), context, globals)
		}
	}
}

func collectIncrementTarget(summary *flowcall.Summary, arena *flowir.Arena, id model.ExprID, context summaryContext, globals map[string]flowir.GlobalDecl) {
	if arena == nil || !arena.Contains(id) {
		flowcall.SummaryMarkUnknownMutableWrite(summary)
		return
	}
	node := arena.NodeAt(id)
	target := flowir.OperandIR{Arena: arena, Expression: id, Parsed: true}
	switch node.Kind {
	case model.ExprName:
		classifyWrite(summary, arena.SymbolValue(node.Symbol()), context, globals)
	case model.ExprArray:
		classifyAssignmentWrite(summary, target, context, globals)
		for index := range int(node.Count) {
			collectIncrementMutation(summary, arena, arena.ArgumentAt(int(node.Left)+index), context, globals)
		}
	default:
		flowcall.SummaryMarkUnknownMutableWrite(summary)
	}
}

func collectNestedNamedSetterEffects(summary *flowcall.Summary, line flowir.Statement, policies ...pkpolicy.NamePolicy) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	direct := line.Statement().Command
	liveCalls, deadCalls, parsed := floweval.SummaryExpressionCallPaths(line.CachedExpression())
	if !parsed {
		if assignment, ok := line.CachedAssignment(); ok {
			liveCalls, deadCalls, parsed = floweval.SummaryExpressionCallPaths(assignment.Value)
		}
	}
	for _, name := range line.MetadataEvaluatedCallNames() {
		name = flowir.StateName(policy, pkpolicy.NameFunctions, name)
		if parsed && deadCalls[name] && !liveCalls[name] {
			continue
		}
		if dynamicNamedVariableSetter(name) && name != direct {
			flowcall.SummaryMarkUnknownMutableWrite(summary)
		}
	}
}

func collectDirectNamedSetterEffect(summary *flowcall.Summary, line flowir.Statement, globals map[string]flowir.GlobalDecl, engine string, policies ...pkpolicy.NamePolicy) {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	command := line.Statement().Command
	if !dynamicNamedVariableSetter(command) {
		return
	}
	effect, certified := line.RuntimeEffect(0, model.RuntimeEffectNamedVariable)
	value, exact := floweval.ExactNamedSetterValue(line.CachedOperands(), effect)
	if command != "SETVAR" || !certified || effect.Operation != model.RuntimeEffectNamedSetVar ||
		effect.Status != model.RuntimeEffectCertified || !effect.TargetCertified || !exact || !value.Tracked() {
		flowcall.SummaryMarkUnknownMutableWrite(summary)
		return
	}
	name := flowir.StateName(policy, pkpolicy.NameVariables, effect.Target.Name)
	if name == "TARGET" {
		summary.TargetWrite = true
	}
	global, ok := globals[name]
	if !ok || !global.Known || global.Count != 1 {
		flowcall.SummaryMarkUnknownMutableWrite(summary)
		return
	}
	switch effect.Target.Kind {
	case model.ActualName:
		recordGlobalWrite(summary, name)
	case model.ActualElement:
		if !effect.Target.Exact || effect.Target.Suffix == "" {
			flowcall.SummaryMarkUnknownMutableWrite(summary)
			return
		}
		recordGlobalElementWrite(summary, name, effect.Target.Suffix)
	default:
		flowcall.SummaryMarkUnknownMutableWrite(summary)
		return
	}
	if spec, ok := flowir.LookupBuiltinSpec(command); ok && flowir.BuiltinSemanticsAvailable(spec, engine) {
		mergeBuiltinEffect(summary, spec)
	}
}

func collectDirectResourceExpressionEffect(summary *flowcall.Summary, line flowir.Statement, engines ...string) {
	engine := ""
	if len(engines) > 0 {
		engine = engines[0]
	}
	assignment, ok := line.CachedAssignment()
	if !ok || !assignment.Value.Parsed {
		return
	}
	node, ok := assignment.Value.Node()
	if !ok || node.Kind != model.ExprCall {
		return
	}
	command := flowir.Key(assignment.Value.Arena.SymbolValue(node.Symbol()))
	if _, operation := floweval.ResourceOperation(command); !flowcertificate.ResourceMutationOperation(operation) {
		return
	}
	if spec, ok := flowir.LookupBuiltinSpec(command); ok {
		if !flowir.BuiltinSemanticsAvailableForKind(spec, engine, contracts.BuiltinMethod) {
			flowcall.SummaryMarkUnknown(summary)
			return
		}
		mergeBuiltinEffect(summary, spec)
	}
}

func collectAssignmentWrite(summary *flowcall.Summary, line flowir.Statement, context summaryContext, globals map[string]flowir.GlobalDecl) {
	if assignment, ok := line.CachedAssignment(); ok {
		if assignment.Target.Name() != "" {
			classifyAssignmentWrite(summary, assignment.Target, context, globals)
		} else {
			flowcall.SummaryMarkUnknownMutableWrite(summary)
		}
		return
	}
	if name, ok := floweval.AssignmentName(line.Statement()); ok {
		classifyWrite(summary, name, context, globals)
	}
}

func collectMutationWrites(summary *flowcall.Summary, line flowir.Statement, context summaryContext, globals map[string]flowir.GlobalDecl) {
	operands := line.CachedOperands()
	st := line.Statement()
	if st.Command == "REPEAT" {
		recordGlobalElementWrite(summary, "COUNT", ":0")
	}
	if st.Command == "FOR" {
		if operand, ok := operands.At(0); ok && operand.Parsed && operand.Name() != "" {
			classifyAssignmentWrite(summary, operand, context, globals)
		} else {
			flowcall.SummaryMarkUnknownMutableWrite(summary)
		}
	}
	for _, index := range contracts.MutationTargetArguments(st.Command) {
		operand, ok := operands.At(index)
		if !ok || !operand.Parsed {
			flowcall.SummaryMarkUnknownMutableWrite(summary)
			continue
		}
		if st.Command == "ARRAYCOPY" && index == 1 {
			node, valid := operand.Node()
			if !valid || node.Kind != model.ExprString {
				flowcall.SummaryMarkUnknownMutableWrite(summary)
				continue
			}
			name := flowir.StateName(context.namePolicy, pkpolicy.NameVariables, operand.Arena.SymbolValue(node.Symbol()))
			if name == "" || !context.locals[name] {
				if _, global := globals[name]; !global {
					if _, system := contracts.SystemVariable(name); !system {
						flowcall.SummaryMarkUnknownMutableWrite(summary)
						continue
					}
				}
			}
			classifyWrite(summary, name, context, globals)
			continue
		}
		if operand.Name() != "" {
			classifyWrite(summary, operand.Name(), context, globals)
		} else {
			flowcall.SummaryMarkUnknownMutableWrite(summary)
		}
	}
}

func collectDirectCommandEffects(summary *flowcall.Summary, command string, engines ...string) {
	engine := ""
	if len(engines) > 0 {
		engine = engines[0]
	}
	if floweval.IsTryFunctionList(command) {
		flowcall.SummaryMarkUnknown(summary)
		return
	}
	if spec, ok := flowir.LookupBuiltinSpec(command); ok && spec.Kind&contracts.BuiltinCommand != 0 && flowir.BuiltinSemanticsAvailableForKind(spec, engine, contracts.BuiltinCommand) {
		mergeBuiltinEffect(summary, spec)
	}
	if _, operation := floweval.ResourceOperation(command); flowcertificate.ResourceMutationOperation(operation) {
		if spec, ok := flowir.LookupBuiltinSpec(command); ok && flowir.BuiltinSemanticsAvailableForKind(spec, engine, contracts.BuiltinCommand) {
			mergeBuiltinEffect(summary, spec)
		}
	}
	if floweval.MutatesCharacterState(command) {
		summary.Effects |= contracts.EffectCharacter
	}
	if floweval.InvalidatesEngineState(command) {
		summary.Effects |= contracts.EffectEngine | contracts.EffectCharacter
	}
}

func classifyAssignmentWrite(summary *flowcall.Summary, target flowir.OperandIR, context summaryContext, globals map[string]flowir.GlobalDecl) {
	node, ok := target.Node()
	if ok && node.Kind == model.ExprName {
		name := flowir.StateName(context.namePolicy, pkpolicy.NameVariables, target.Name())
		if variable, known := contracts.SystemVariable(name); !exactGlobal(globals, name) && known && variable.Modeled && variable.Writable && variable.Storage == contracts.VariableGlobal && variable.Rank == 1 {
			classifyElementWrite(summary, name, ":0", context, globals)
			return
		}
	}
	if !ok || node.Kind != model.ExprArray {
		classifyWrite(summary, target.Name(), context, globals)
		return
	}
	suffix, exact := floweval.ConstantArraySuffixID(target.Arena, node)
	if !exact {
		classifyWrite(summary, target.Name(), context, globals)
		return
	}
	name := flowir.StateName(context.namePolicy, pkpolicy.NameVariables, target.Arena.SymbolValue(node.Symbol()))
	classifyElementWrite(summary, name, suffix, context, globals)
}

func classifyElementWrite(summary *flowcall.Summary, name, suffix string, context summaryContext, globals map[string]flowir.GlobalDecl) {
	name = flowir.StateName(context.namePolicy, pkpolicy.NameVariables, name)
	if name == "TARGET" && suffix == ":0" {
		summary.TargetWrite = true
	}
	if classifyRefElementWrite(summary, name, suffix, context.function, context.namePolicy) {
		return
	}
	if context.locals[name] {
		return
	}
	if global, ok := globals[name]; ok && global.Known && global.Count == 1 {
		recordGlobalElementWrite(summary, name, suffix)
		return
	}
	if classifySystemElementWrite(summary, name, suffix) {
		return
	}
	classifyWrite(summary, name, context, globals)
}

func classifyRefElementWrite(summary *flowcall.Summary, name, suffix string, function flowir.Function, policies ...pkpolicy.NamePolicy) bool {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	for i, parameter := range function.ParamNames {
		if flowir.StateName(policy, pkpolicy.NameVariables, parameter) != name {
			continue
		}
		if i < len(function.ParamRefs) && function.ParamRefs[i] {
			recordRefElementWrite(summary, i, suffix)
			return true
		}
	}
	return false
}

func recordRefElementWrite(summary *flowcall.Summary, index int, suffix string) {
	if summary.RefParams == nil {
		summary.RefParams = map[int]bool{}
	}
	if summary.RefElements == nil {
		summary.RefElements = map[int]map[string]bool{}
	}
	summary.RefParams[index] = true
	if summary.RefElements[index] == nil {
		summary.RefElements[index] = map[string]bool{}
	}
	summary.RefElements[index][suffix] = true
}

func recordGlobalElementWrite(summary *flowcall.Summary, name, suffix string) {
	if summary.GlobalElements == nil {
		summary.GlobalElements = map[string]bool{}
	}
	summary.GlobalElements["$ARRAY:"+name+suffix] = true
}

func classifySystemElementWrite(summary *flowcall.Summary, name, suffix string) bool {
	variable, ok := contracts.SystemVariable(name)
	if !ok {
		return false
	}
	switch {
	case !variable.Writable || variable.Storage == contracts.VariableEngine:
		summary.Effects |= contracts.EffectEngine
	case variable.Storage != contracts.VariableLocal:
		recordGlobalElementWrite(summary, name, suffix)
	}
	return true
}

func dynamicNamedVariableSetter(name string) bool {
	return name == "SETVAR" || name == "VARSETEX" || name == "MAP_GETKEYS"
}

func classifyWrite(summary *flowcall.Summary, name string, context summaryContext, globals map[string]flowir.GlobalDecl) {
	name = flowir.StateName(context.namePolicy, pkpolicy.NameVariables, name)
	if name == "" {
		flowcall.SummaryMarkUnknownMutableWrite(summary)
		return
	}
	if name == "TARGET" {
		summary.TargetWrite = true
	}
	if classifyRefWrite(summary, name, context.function, context.namePolicy) || context.locals[name] {
		return
	}
	if global, ok := globals[name]; ok && global.Known && global.Count == 1 {
		recordGlobalWrite(summary, name)
		return
	}
	if flowir.ReadonlyBuiltinVariables[name] || isEngineStateVariable(name) {
		summary.Effects |= contracts.EffectEngine
		return
	}
	if classifySystemWrite(summary, name) {
		return
	}
	recordGlobalWrite(summary, name)
}

func classifyRefWrite(summary *flowcall.Summary, name string, function flowir.Function, policies ...pkpolicy.NamePolicy) bool {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	for i, parameter := range function.ParamNames {
		if flowir.StateName(policy, pkpolicy.NameVariables, parameter) != name {
			continue
		}
		if i < len(function.ParamRefs) && function.ParamRefs[i] {
			recordRefWrite(summary, i)
			return true
		}
	}
	return false
}

func recordRefWrite(summary *flowcall.Summary, index int) {
	if summary.RefParams == nil {
		summary.RefParams = map[int]bool{}
	}
	if summary.RefWhole == nil {
		summary.RefWhole = map[int]bool{}
	}
	summary.RefParams[index] = true
	summary.RefWhole[index] = true
}

func recordGlobalWrite(summary *flowcall.Summary, name string) {
	if summary.Globals == nil {
		summary.Globals = map[string]bool{}
	}
	summary.Globals[name] = true
}

func classifySystemWrite(summary *flowcall.Summary, name string) bool {
	variable, ok := contracts.SystemVariable(name)
	if !ok {
		return false
	}
	switch {
	case !variable.Writable || variable.Storage == contracts.VariableEngine:
		summary.Effects |= contracts.EffectEngine
	case variable.Storage != contracts.VariableLocal:
		recordGlobalWrite(summary, name)
	}
	return true
}

func isEngineStateVariable(name string) bool {
	switch name {
	case "RESULT", "RESULTS", "TARGET", "MASTER", "ASSI", "PLAYER", "CHARANUM", "LINECOUNT":
		return true
	}
	return false
}
