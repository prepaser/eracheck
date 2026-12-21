package flow

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowsummary "github.com/prepaser/eracheck/internal/flow/internal/summary"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	proofloop "github.com/prepaser/eracheck/internal/proofkernel/loop"
	"github.com/prepaser/eracheck/internal/proofpolicy"

	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/stagemetrics"
)

const frontendCollectionThreshold = 500_000

func collectAfterFrontend(statementCount int) bool {
	return statementCount >= frontendCollectionThreshold
}

func analyzeLoadedProject(
	root string,
	loaded model.Project,
	semanticResult *model.SemanticResult,
	options Options,
	audits ...*flowproof.Era200AuditCollector,
) (*projectIR, error) {
	return analyzeLoadedProjectWithTiming(root, loaded, semanticResult, options, nil, audits...)
}

func analyzeLoadedProjectWithTiming(
	root string,
	loaded model.Project,
	semanticResult *model.SemanticResult,
	options Options,
	timer *stagemetrics.Collector,
	audits ...*flowproof.Era200AuditCollector,
) (*projectIR, error) {
	return analyzeLoadedProjectSelectedWithTiming(root, loaded, semanticResult, options, timer, nil, audits...)
}

func analyzeLoadedProjectSelectedWithTiming(
	root string,
	loaded model.Project,
	semanticResult *model.SemanticResult,
	options Options,
	timer *stagemetrics.Collector,
	functions map[string]map[int]bool,
	audits ...*flowproof.Era200AuditCollector,
) (*projectIR, error) {
	var audit *flowproof.Era200AuditCollector
	if len(audits) > 0 {
		audit = audits[0]
	}
	if semanticResult == nil {
		return nil, fmt.Errorf("semantic result is nil")
	}
	loaded = loaded.WithAssignments(semanticResult.Assignments)
	if err := validateRuntimeOptions(options); err != nil {
		return nil, err
	}
	policy := model.AnalysisPolicyFor(options.AnalysisLevel)
	if !policy.LocalFlow || !loaded.LoaderFacts().Runtime.AbstractNamesSupported() {
		var result *flowproof.WorkResult
		var err error
		if policy.Semantic {
			result, err = analyzeStaticProject(root, loaded, semanticResult, options)
		} else {
			result, err = sourceResult(loaded, options, root)
		}
		if err != nil {
			return nil, err
		}
		if policy.LocalFlow && !loaded.LoaderFacts().Runtime.AbstractNamesSupported() {
			result.Analysis = model.AnalysisPolicyFor(model.AnalysisLevelLight).InfoForSources(loaded.SourcesComplete())
			result.Analysis.Level = policy.Level
		}
		return &projectIR{result: result, options: options}, err
	}
	activeBuiltins, err := builtinProfile(options, proofpolicy.Names(loaded.LoaderFacts().Runtime))
	if err != nil {
		return nil, err
	}
	r := flowproof.NewAnalysisResult(1, loaded.FileCount(), options.Proofs,
		model.AnalysisPolicyFor(options.AnalysisLevel).InfoForSources(loaded.SourcesComplete()))
	r.Audit = audit
	loadedSources := loaded.SourceView()
	audit.SetSourceEvidence(root, loadedSources, options.Engine)
	var modelReader model.IRReader
	if len(loadedSources) > 0 {
		modelReader = loadedSources[0].IR
	}
	loaderFacts := loaded.LoaderFacts()
	if semanticResult.BoundERDNameTables.Tables != nil {
		loaderFacts.ERDNameTables = semanticResult.BoundERDNameTables
	}
	r.LoadTimeReduction = loaderFacts.Runtime.ReduceArgumentOnLoad == model.ArgumentReduction("YES")
	p := &projectIR{
		root:               root,
		options:            options,
		runtime:            loaderFacts.Runtime,
		namePolicy:         proofpolicy.Names(loaderFacts.Runtime),
		syntaxPolicy:       proofpolicy.Syntax(loaderFacts.Runtime, loaderFacts.Debug),
		result:             r,
		files:              loaded.Files(),
		cfgReportFunctions: functions,
		loadedSources:      loadedSources,
		sourcesIncomplete:  !loaded.SourcesComplete() || loaded.SourceSetAmbiguous(),
		sources:            map[string]flowir.Source{},
		functions:          map[string]flowir.Function{},
		sourceView:         flowir.NewFrozenModelStatementView(modelReader, loadedSources, proofpolicy.Names(loaderFacts.Runtime)).WithCompleteStringArrayEvidence(loaded.SourcesComplete() && !loaded.SourceSetAmbiguous()),
		macros:             loaded.MacroView(),
		csvNameTables:      loaderFacts.CSVNameTables,
		erdNameTables:      loaderFacts.ERDNameTables,
		globalDecls:        map[string]flowir.GlobalDecl{},
		lazy:               lazyManifestFromModel(loaderFacts.Lazy),
		activeBuiltins:     activeBuiltins,
		autoConvertArgs:    loaderFacts.AutoConvertArguments,
		allowOmittedArgs:   loaderFacts.AllowOmittedArguments,
		stageTimer:         timer,
		dynamicExpressions: flowir.NewExprArena(),
		returnRegionPlans:  map[string]*flowproof.ReturnRegionPlan{},
		returnRegionGates:  map[string]proofloop.ReturnRegionsGate{},
	}
	p.sourceView.Engine = options.Engine
	p.cfgScratch.RetainedExpressions = p.dynamicExpressions
	r.Metrics = &p.metrics
	if timer != nil {
		p.metrics.EnableSummaryCostTiming()
	}
	p.variableSizes = loaderFacts.VariableSizes
	if loaderFacts.VariableSizeFacts.Bounds != nil {
		p.variableSizes = loaderFacts.VariableSizeFacts.Bounds
	}
	if len(loaderFacts.VariableSizeFacts.Unknown) != 0 {
		filtered := make(map[string][]int, len(p.variableSizes))
		for name, dimensions := range p.variableSizes {
			if !loaderFacts.VariableSizeFacts.Unknown[name] {
				filtered[name] = dimensions
			}
		}
		p.variableSizes = filtered
	}
	p.variableSizes = pkclaims.VariableSizesWithDefaults(p.variableSizes, loaderFacts.VariableSizeFacts.Forbidden, loaderFacts.VariableSizeFacts.Unknown)
	p.aliases = loaderFacts.Aliases
	p.functions = functionsFromSemanticWithPolicy(*semanticResult, p.namePolicy)
	p.invalidFunctionHeaders = make(map[flowir.Location]bool)
	for at := range semanticResult.InvalidFunctionHeaders {
		p.invalidFunctionHeaders[flowir.Location{File: at.File, Line: at.Line, Column: at.Column}] = true
	}
	for _, source := range p.loadedSources {
		for _, line := range source.Lines {
			if line.Analyze && line.Ambiguous && line.FunctionScopeCertain {
				p.invalidFunctionHeaders[flowir.Location{File: source.Path, Line: int(line.Line), Column: 1}] = true
			}
		}
	}
	for _, function := range semanticResult.Functions {
		if function.Header.Error != "" && function.At.File != "" {
			at := function.At
			p.invalidFunctionHeaders[flowir.Location{File: at.File, Line: at.Line, Column: at.Column}] = true
		}
		if !function.Definite || function.Ambiguous || function.Duplicate {
			continue
		}
		for _, parameter := range function.Header.Parameters {
			store := model.NewExprStore()
			id, parsed := model.ParseExpression(&store, parameter.Name)
			node, found := store.Node(id)
			if !parameter.Assignable && parsed && found && node.Kind != model.ExprName && node.Kind != model.ExprArray {
				at := function.At
				p.invalidFunctionHeaders[flowir.Location{File: at.File, Line: at.Line, Column: at.Column}] = true
				break
			}
		}
	}
	for name, function := range p.functions {
		if p.invalidFunctionHeaders[function.At] {
			function.Definite = false
			function.Ambiguous = true
			p.functions[name] = function
		}
	}
	p.uncertainBuiltinNames = make(map[string]bool)
	for _, source := range p.loadedSources {
		if source.LoaderEffectsOpaque || source.DecodingAmbiguous {
			for spec := range contracts.BuiltinViews {
				p.uncertainBuiltinNames[spec.Name] = true
			}
		} else if source.SourceSetAmbiguous {
			for _, function := range source.Functions {
				if name, ok := p.namePolicy.Normalize(pkpolicy.NameFunctions, source.IR.Symbol(function.Name)); ok {
					p.uncertainBuiltinNames[name] = true
				}
			}
		}
	}
	p.sourceView.BindMetadataFunctions(p.functions, p.options.Builtins, !p.sourcesIncomplete)
	p.functionLocalDimensions = flowproof.LocalDimensionsFromSemantic(*semanticResult, p.namePolicy)
	p.functionLocalDecls = functionLocalDeclarationsFromSemantic(*semanticResult, p.namePolicy)
	constantBindings := flowir.NewConstantCallBindings(p.functions, options.Engine, p.namePolicy, closedWorld(options) && !p.sourcesIncomplete, options.Builtins)
	for name := range p.uncertainBuiltinNames {
		constantBindings.Custom[name] = true
	}
	flowir.BindConstantArena(p.sourceView.Arena, constantBindings)
	flowir.BindConstantArena(p.dynamicExpressions, constantBindings)
	p.cfgScratch.ConstantBindings = constantBindings
	p.globalDecls = globalsFromSemanticWithPolicy(*semanticResult, p.namePolicy)
	p.globalConfig = flowcertificate.GlobalConfigConstants(p.globalDecls, p.namePolicy)
	p.dynamicCallArguments = semanticResult.DynamicCallArguments
	if policy.Summaries {
		p.formRefs = formsFromSemanticWithPolicy(*semanticResult, p.namePolicy)
		p.callEvents = eventCallsFromSemanticWithPolicy(*semanticResult, p.namePolicy)
		p.exprRefs = expressionsFromSemanticWithPolicy(*semanticResult, p.namePolicy)
		p.cycleExprRefs = expressionRefsWithPolicy(*semanticResult, p.namePolicy, true)
		p.calls = mergeSourceCalls(callsFromSemanticWithPolicy(*semanticResult, p.namePolicy), nil)
	} else {
		p.checkedCalls = checkedCallIdentities(*semanticResult, p.namePolicy)
	}
	p.declarationValidity = declarationValidityFromSemantic(*semanticResult)
	p.declarationBindings = declarationBindingsFromSemantic(*semanticResult)
	p.configBindings = flowcertificate.ConfigBindingsFromSemantic(*semanticResult, p.namePolicy)
	if p.sourceView != nil {
		p.runtimeProof = flowcertificate.NewRuntimeProofContextWithPolicy(modelReader, semanticResult.RuntimeEffects, *semanticResult, loaderFacts, p.namePolicy, options.Engine)
		r.SummaryRuntimeProof = p.runtimeProof
		p.sourceView.RuntimeEffects = p.runtimeProof.Effects
	}
	r.RuntimeChecks = semanticResult.RuntimeChecks
	for _, diagnostic := range r.RuntimeChecks {
		if diagnostic.ParseFailed {
			if p.parseFailures == nil {
				p.parseFailures = make(map[model.StatementID]bool)
			}
			p.parseFailures[diagnostic.Statement] = true
		}
	}
	semanticCandidates := semanticResult.Candidates
	*semanticResult = model.SemanticResult{}
	p.ParseSources()
	if policy.Summaries {
		for _, pending := range p.result.DeferredForRanges {
			if guard, ok := flowproof.GuardedReturnCall(pending.Claim, pending.Claim.ForRange.Source); ok {
				p.returnRegionPlans[guard.Name] = nil
			}
		}
		p.PrepareReturnRegionGates()
	}
	p.loadedSources = nil
	p.declarationValidity = nil
	p.declarationBindings = nil
	if p.sourceView != nil && collectAfterFrontend(p.sourceView.Reader.StatementCount()) {
		runtime.GC()
	}
	p.CheckSemantics()
	if count := p.runtimeProof.UnresolvedDynamicCalls(); count != 0 {
		model.EnsureWithheld(&p.result.Analysis, p.options.AnalysisLevel).DynamicCalls = count
	}
	flowproof.ReportRuntimeChecks(p.result)
	r.FinishTerminalReports(semanticCandidates)
	p.ReleaseVerificationContext()
	p.runtimeProof = nil
	r.SummaryRuntimeProof = nil
	p.sourceView.RuntimeEffects = nil
	p.sourceView.Sources = nil
	p.sourceView.SourceByPath = nil
	p.sourceView.FunctionRanges = nil
	flowproof.SortDiagnostics(r.Diagnostics)
	return p, nil
}

func (p *projectIR) ParseSources() {
	p.constantBase = flowproof.GlobalConstValues(p.globalDecls)
	defer func() { p.constantBase = nil }()
	for _, loaded := range p.loadedSources {
		source, ok := p.ParseFile(loaded)
		if !ok {
			continue
		}
		p.encodings.add(loaded)
		p.sources[loaded.Path] = source
	}
}

func (p *projectIR) CheckSemantics() {
	r := p.result
	options := p.options
	policy := model.AnalysisPolicyFor(options.AnalysisLevel)
	if !policy.Summaries {
		p.CheckLocalSemantics()
		p.ResolveDeferredForRanges(nil, nil)
		return
	}
	functionBodies := flowsummary.UniqueFunctionBodies(p.sources, p.functions)
	if p.projectedCallFree(functionBodies) {
		available := p.AvailableFunctions()
		closedProfile := closedWorld(options) && !p.sourcesIncomplete
		selected := p.projectedBodies(functionBodies)
		r.Audit.SetSummaryEvidence(selected)
		r.Audit.CollectSelectors(selected, available, closedProfile)
		p.CheckLocalSemantics()
		p.ResolveDeferredForRanges(nil, nil)
		return
	}
	r.Audit.SetSummaryEvidence(functionBodies)
	plans := flowsummary.NewFunctionSummaryPlanConfig(functionBodies, p.functions, options.Engine, p.namePolicy)
	plans.Debug = options.Debug
	symbolFacts := p.ProjectSymbolFacts()
	available := p.AvailableFunctions()
	closedProfile := closedWorld(options) && !p.sourcesIncomplete
	globalConstants := flowproof.GlobalConstValues(p.globalDecls)
	summaryBase := flowsummary.NewFunctionSummaryBase(functionBodies, p.functions, p.globalDecls, p.namePolicy).WithPlans(plans).WithMetrics(&p.metrics).WithStageTimer(p.stageTimer).WithReturnRegions(&p.returnRegionPlans, &p.returnRegionGates).WithNamePolicy(p.namePolicy).WithSyntaxPolicy(p.syntaxPolicy).WithEngine(p.options.Engine)
	if p.runtimeProof != nil {
		summaryBase = summaryBase.WithCharacterCatalog(p.runtimeProof.Catalog).WithVerificationContext(p.verificationContext)
	}
	finishSummary := p.stageTimer.Begin("summary")
	invocations := p.SolveFunctionSummaryCalls(
		summaryBase, functionBodies, globalConstants, symbolFacts, available, closedProfile,
	)
	p.ResolveDeferredForRanges(functionBodies, p.returnRegionGates)
	finishSummary()
	r.Audit.CollectSelectors(functionBodies, available, closedProfile)
	summaries := flowcall.FunctionSummaryFacts(p.functionSummaries)
	authorities := flowcall.FunctionSummaryAuthorities(p.functionSummaries, p.namePolicy)
	if p.runtimeProof != nil {
		authorities = authorities.WithExistCSV(p.runtimeProof.ExistCSV, p.runtimeProof.HasExistCSV)
		authorities = authorities.WithERD(p.runtimeProof.Erd, p.runtimeProof.HasERD)
	}
	addDisabledBuiltinFacts(summaries, options.Engine)
	addRuntimeValueFacts(summaries, symbolFacts)
	cycleRefs := append(p.exprRefs, p.cycleExprRefs...)
	cycles := flowproof.PrepareCallCycles(p.calls, cycleRefs, p.functions, p.activeBuiltins)
	if len(p.callEvents) != 0 || cycles.HasReferences() {
		p.cfgReportFunctions = nil
	}
	p.exprRefs = nil
	p.cycleExprRefs = nil
	p.formRefs = nil
	finishCFG := p.stageTimer.Begin("cfg")
	deadLines := p.CheckCFGs(globalConstants, summaries, symbolFacts, available, closedProfile, invocations, authorities, cycles.Sites)
	finishCFG()
	r.Functions = len(p.functions)
	flowproof.CheckCommandCalls(r, p.calls, p.functions, p.activeBuiltins, closedProfile, p.autoConvertArgs, p.allowOmittedArgs, floweval.ExpressionStringTypeContext{Engine: options.Engine, Policy: p.namePolicy, Custom: options.Builtins})
	flowproof.CheckCallEventContexts(r, p.callEvents, p.calls, p.functions, deadLines, p.namePolicy, p.options.Engine)
	cycles.Report(r, p.functions, deadLines)
	addEncodingSummary(r, p.root, p.encodings)
	flowsummary.CompactFunctionSummaries(p.functionSummaries)
}

func (p *projectIR) ProjectSymbolFacts() flowvalue.Env {
	facts := flowvalue.Env{}
	floweval.AddAbstractEngineFact(facts, p.options.Engine)
	if p.runtime.Loaded {
		switch p.runtime.SPCharacters {
		case model.TriDisabled:
			facts[flowvalue.AbstractSPCharacters] = flowvalue.Constant(0)
		case model.TriEnabled:
			facts[flowvalue.AbstractSPCharacters] = flowvalue.Constant(1)
		}
	}
	switch p.runtime.SystemIgnoreTripleSymbol {
	case model.TriDisabled:
		facts[flowvalue.AbstractIgnoreTripleSymbolFact] = flowvalue.Constant(0)
	case model.TriEnabled:
		facts[flowvalue.AbstractIgnoreTripleSymbolFact] = flowvalue.Constant(1)
	}
	if p.runtime.Loaded && (strings.EqualFold(strings.TrimSpace(p.runtime.TextDrawingMode), "WINAPI") || strings.TrimSpace(p.runtime.TextDrawingMode) == "") {
		facts[flowvalue.AbstractWinAPIDrawingModeFact] = flowvalue.Constant(1)
	}
	if p.runtimeProof != nil && p.runtimeProof.FontSizeKnown {
		facts[flowcertificate.AbstractFontSizeFact] = flowvalue.Constant(p.runtimeProof.FontSize)
	}
	if strings.EqualFold(strings.TrimSpace(p.options.Engine), "emuera-em") {
		p.AddExistVarFacts(facts)
	}
	p.AddGameBaseDefaultCharacterFact(facts)
	for name := range p.macros {
		if macro, ok := p.namePolicy.NormalizeLiteral(pkpolicy.NameVariables, name); ok && macro != "" {
			facts["$ISDEFINED:"+macro] = flowvalue.Constant(1)
		}
	}
	for name, enabled := range p.options.Builtins {
		if normalized, ok := p.namePolicy.Normalize(pkpolicy.NameFunctions, name); enabled && ok {
			facts[flowvalue.AbstractUserFunctionPrefix+normalized] = flowvalue.Constant(1)
		}
	}
	for name := range p.uncertainBuiltinNames {
		facts[flowvalue.AbstractUserFunctionPrefix+name] = flowvalue.Constant(1)
	}
	for name, f := range p.functions {
		if f.Expression || f.Ambiguous || f.Duplicate {
			facts[flowvalue.AbstractUserFunctionPrefix+name] = flowvalue.Constant(1)
		}
		if !f.Definite || f.Ambiguous || f.Duplicate || flowir.EventFunctionForRuntime(p.namePolicy, p.options.Engine, f.Name) {
			continue
		}
		facts["$EXISTFUNCTION:"+f.Name] = flowvalue.Constant(existFunctionValue(f))
		facts["$EXISTFUNCTION_CI:"+pkpolicy.InvariantUpper(name)] = flowvalue.Constant(existFunctionValue(f))
		if f.Expression && f.ParamCount == 0 && !flowir.IsBuiltinMethod(name) {
			facts["$EXISTMETH:"+f.Name] = flowvalue.Constant(existMethodValue(f))
		}
	}
	return facts
}

func (p *projectIR) AddExistVarFacts(facts flowvalue.Env) {
	if p.runtimeProof == nil {
		return
	}
	add := func(name string) {
		capability, ok := p.runtimeProof.ExistVars.Query(name)
		if !ok {
			return
		}
		value, ok := capability.Value()
		if !ok {
			return
		}
		holder := flowvalue.Value{Metadata: &flowvalue.AbstractValueMetadata{ExistVar: &capability}}
		fact := flowvalue.WithAbstractDependency(flowvalue.Constant(value), flowvalue.AbstractSymbolProof, flowvalue.AbstractExistVarPrefix+pkpolicy.OrdinalIgnoreCaseFold(name))
		fact.Metadata = holder.Metadata
		facts[flowvalue.AbstractExistVarPrefix+pkpolicy.OrdinalIgnoreCaseFold(name)] = fact
	}
	for _, spec := range contracts.SystemVariableSpecs() {
		if spec.Modeled && spec.Storage != contracts.VariableLocal {
			add(spec.Name)
		}
	}
	for name := range p.globalDecls {
		add(name)
	}
}

func (p *projectIR) AddGameBaseDefaultCharacterFact(facts flowvalue.Env) {
	if p.runtimeProof == nil {
		return
	}
	value, ok := proofsource.QueryGameBaseDefaultCharacterCapability(p.runtimeProof.GameBaseValue)
	if !ok {
		return
	}
	capability := p.runtimeProof.GameBaseValue
	fact := flowvalue.WithAbstractDependency(flowvalue.Constant(int(value)), flowvalue.AbstractSymbolProof, "GAMEBASE_DEFAULTCHARA")
	fact.Metadata = &flowvalue.AbstractValueMetadata{GameBase: &capability}
	facts["GAMEBASE_DEFAULTCHARA"] = fact
}

func existFunctionValue(f flowir.Function) int {
	if !f.Expression {
		return 1
	}
	if f.StringReturn {
		return 3
	}
	return 2
}

func existMethodValue(f flowir.Function) int {
	if f.StringReturn {
		return 2
	}
	return 1
}

func (p *projectIR) AvailableFunctions() map[string]bool {
	available := make(map[string]bool, len(p.functions)+len(p.activeBuiltins))
	for name, function := range p.functions {
		available[name] = function.Definite
	}
	for name := range p.activeBuiltins {
		available[name] = true
	}
	return available
}

func (p *projectIR) SolveFunctionSummaryCalls(
	base flowsummary.FunctionSummaryBase,
	bodies map[string]flowir.Body,
	globalConstants map[string]int,
	symbolFacts flowvalue.Env,
	available map[string]bool,
	closedProfile bool,
) map[flowir.Location][]flowcall.SummaryInvocation {
	rawFormTargets := make(map[string]bool)
	summaryExpressions := append([]flowcall.ExprRef(nil), p.exprRefs...)
	for _, source := range p.sources {
		variableForm := false
		for index := range source.LineCount() {
			line := source.Line(index)
			statement := line.Statement()
			if !variableForm && application.FormChoiceCall(statement.Command) && strings.Contains(statement.Operands, "%") {
				_, variableForm = application.FormVariableName(statement.Text, line.NamePolicy(), p.syntaxPolicy)
			}
			for _, target := range formCandidateNames(line, p.syntaxPolicy) {
				rawFormTargets[flowir.FunctionReferenceName(p.namePolicy, target)] = true
			}
			if target, ok := flowcertificate.ConditionalRawFormattedCallTarget(line); ok {
				rawFormTargets[target] = true
			}
			if increment, delta := line.CachedIncrement(); delta != 0 && increment.Parsed {
				node, valid := increment.Node()
				if valid && node.Kind == model.ExprName {
					name := flowir.StateName(p.namePolicy, pkpolicy.NameVariables, increment.Arena.SymbolValue(node.Symbol()))
					if global, found := p.globalDecls[name]; found && global.Known && global.Count == 1 && !global.Decl.String && !global.Decl.Ref && !global.Decl.Constant {
						if owner := flowir.StatementFunctionOwner(line); owner != "" {
							rawFormTargets[owner] = true
						}
					}
				}
			}
			if target, ok := flowcertificate.RawFormattedCallTarget(line); ok {
				rawFormTargets[target] = true
				function, found := p.functions[target]
				if !found || !function.Definite || function.Ambiguous || function.Duplicate || !function.Expression || function.StringReturn || len(function.ParamNames) != 0 || p.activeBuiltins[target] {
					continue
				}
				summaryExpressions = append(summaryExpressions, flowcall.ExprRef{
					Target: target, Fn: flowir.StatementFunctionOwner(line), At: line.Location(),
					Statement: model.StatementID(line.Index()), Certain: true, Source: true,
				})
			}
		}
		if variableForm {
			for _, target := range formVariableCandidateNames(source, p.syntaxPolicy) {
				name := flowir.FunctionReferenceName(p.namePolicy, target)
				if _, exists := p.functions[name]; exists {
					rawFormTargets[name] = true
				}
			}
		}
	}
	var invocations map[flowir.Location][]flowcall.SummaryInvocation
	var previous map[string]flowcall.Summary
	var changedFunctions map[string]bool
	for {
		if model.AnalysisPolicyFor(p.options.AnalysisLevel).FormFixedPoint {
			p.metrics.RecordFormRound()
		}
		p.functionSummaries = base.Solve(
			bodies, p.globalDecls, p.calls, summaryExpressions, p.formRefs,
			p.activeBuiltins, flowsummary.FunctionSummarySolveOptions{
				Available: available, ClosedWorld: closedProfile,
				Previous: previous, Changed: changedFunctions, RawFormTargets: rawFormTargets,
			},
		)
		summaries := flowcall.FunctionSummaryFacts(p.functionSummaries)
		authorities := flowcall.FunctionSummaryAuthorities(p.functionSummaries, p.namePolicy)
		if p.runtimeProof != nil {
			authorities = authorities.WithERD(p.runtimeProof.Erd, p.runtimeProof.HasERD)
		}
		addDisabledBuiltinFacts(summaries, p.options.Engine)
		addRuntimeValueFacts(summaries, symbolFacts)
		invocations = flowsummary.ResolvedSummaryInvocations(p.calls, p.exprRefs, p.functionSummaries)
		if !model.AnalysisPolicyFor(p.options.AnalysisLevel).FormFixedPoint {
			return invocations
		}
		finishForm := p.stageTimer.Begin("form")
		discovered := p.DiscoverFormCalls(
			globalConstants, summaries, symbolFacts, available, closedProfile, invocations, authorities,
		)
		finishForm()
		p.bindDynamicCallArguments(discovered)
		changedFunctions = appendNewCalls(&p.calls, discovered, p.namePolicy)
		if len(changedFunctions) == 0 {
			return invocations
		}
		previous = p.functionSummaries
	}
}

func addRuntimeValueFacts(dst, src flowvalue.Env) {
	for name, value := range src {
		if strings.HasPrefix(name, flowvalue.AbstractProfilePrefix) || strings.HasPrefix(name, flowvalue.AbstractExistVarPrefix) || strings.HasPrefix(name, flowvalue.AbstractUserFunctionPrefix) ||
			name == "GAMEBASE_DEFAULTCHARA" {
			dst[name] = value
		}
	}
}

func addDisabledBuiltinFacts(summaries flowvalue.Env, engine string) {
	for spec := range contracts.BuiltinViews {
		name := spec.Name
		if spec.Kind&BuiltinMethod != 0 && !flowir.BuiltinSemanticsAvailableForKind(spec, engine, BuiltinMethod) {
			summaries[flowvalue.AbstractDisabledPrefix+name] = flowvalue.Constant(1)
		}
	}
}

type encodingSummary struct {
	common []string
	groups map[string]int
}

func (s *encodingSummary) add(source model.SourceFile) {
	possible := source.PossibleEncodings
	if len(possible) == 0 {
		if source.Encoding == "" {
			return
		}
		possible = []string{source.Encoding}
	}
	if s.groups == nil {
		s.groups = make(map[string]int)
		s.common = slices.Clone(possible)
	} else {
		s.common = slices.DeleteFunc(s.common, func(enc string) bool { return !slices.Contains(possible, enc) })
	}
	s.groups[strings.Join(possible, " or ")]++
}

func addEncodingSummary(r *flowproof.WorkResult, root string, encodings encodingSummary) {
	if len(encodings.common) != 0 || len(encodings.groups) < 2 {
		return
	}
	parts := make([]string, 0, len(encodings.groups))
	for enc, n := range encodings.groups {
		parts = append(parts, fmt.Sprintf("%s (%d)", enc, n))
	}
	sort.Strings(parts)
	flowproof.Add(r, flowir.Location{File: root, Line: 1, Column: 1}, flowreport.Info, "ERA003", "mixed source encodings: "+strings.Join(parts, ", "))
}

func builtinProfile(options Options, policy pkpolicy.NamePolicy) (map[string]bool, error) {
	out := map[string]bool{}
	engine := strings.TrimSpace(options.Engine)
	if engine == "" {
		engine = "common"
	}
	for name := range flowir.Builtins {
		spec, ok := flowir.LookupBuiltinSpec(name)
		if !ok || flowir.BuiltinAvailableForKind(spec, engine, BuiltinCommand) {
			out[name] = true
		}
	}
	for name, enabled := range options.Builtins {
		if enabled {
			if normalized, known := policy.Normalize(pkpolicy.NameFunctions, name); known {
				out[normalized] = true
			}
		}
	}
	return out, nil
}

func validateRuntimeOptions(options Options) error {
	if _, err := model.NormalizeAnalysisLevel(options.AnalysisLevel); err != nil {
		return err
	}
	engine := strings.ToLower(strings.TrimSpace(options.Engine))
	if engine == "" {
		engine = "common"
	}
	switch engine {
	case "common", "emuera-em", "emuera-1824":
	default:
		return fmt.Errorf("unknown engine %q", options.Engine)
	}
	_, err := model.NormalizeWorld(options.World)
	return err
}

func closedWorld(options Options) bool {
	return strings.EqualFold(strings.TrimSpace(options.World), "closed")
}

type lazyManifest struct {
	providers map[string]lazyProvider
	roots     []string
	problems  []lazyProblem
}

type lazyProvider struct {
	path string
	at   flowir.Location
}

type lazyProblem struct {
	at      flowir.Location
	message string
}

func lazyManifestFromModel(source model.LazyManifest) lazyManifest {
	manifest := lazyManifest{providers: map[string]lazyProvider{}, roots: append([]string(nil), source.Roots...)}
	for name, provider := range source.Providers {
		manifest.providers[name] = lazyProvider{path: provider.Path, at: flowir.Location{File: provider.At.File, Line: provider.At.Line, Column: provider.At.Column}}
	}
	for _, problem := range source.Problems {
		manifest.problems = append(manifest.problems, lazyProblem{
			at: flowir.Location{File: problem.At.File, Line: problem.At.Line, Column: problem.At.Column}, message: problem.Message,
		})
	}
	return manifest
}

func lazyPath(root, path string) string {
	path = strings.ReplaceAll(strings.TrimSpace(path), `\`, string(filepath.Separator))
	return strings.ToLower(filepath.Clean(filepath.Join(root, path)))
}

func withinLazyRoot(path string, roots []string) bool {
	for _, root := range roots {
		if path == root || strings.HasPrefix(path, root+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func (m lazyManifest) Resolves(name, first, second string) (string, bool) {
	provider, ok := m.providers[name]
	if !ok {
		return "", false
	}
	first, second = lazyPath("", first), lazyPath("", second)
	return provider.path, withinLazyRoot(first, m.roots) && withinLazyRoot(second, m.roots)
}
