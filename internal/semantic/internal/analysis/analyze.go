package analysis

import (
	"cmp"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func Analyze(project model.Project, config model.Config) model.SemanticResult {
	return PrepareLoading(project, config).Analyze()
}

func (loading *LoadingResult) Analyze() model.SemanticResult {
	return loading.AnalyzeBodies(loading.project)
}

// AnalyzeBodies keeps the complete loading environment for selected function bodies.
func (loading *LoadingResult) AnalyzeBodies(bodies model.Project) model.SemanticResult {
	if loading.done {
		return loading.analyzer.result
	}
	loading.done = true
	analyzer, project := loading.analyzer, loading.project
	config := analyzer.config
	bodies = bodies.WithAssignments(analyzer.result.Assignments)
	analyzer.collectPossiblePrivateFileEffects(project)
	privateDeclarationFile := uniquePrivateDeclarationFile(project)
	for index, source := range bodies.SourceView() {
		if !isHeader(source) {
			analyzer.beginPrivateFile(source.Path)
			analyzer.file(source)
			analyzer.replayPrivateFile(project, project.SourceView()[index], privateDeclarationFile == source.Path)
		}
	}
	analyzer.widenUnorderedPrivateEffects()
	analyzer.applyUncertainSourceDeclarations()
	analyzer.functionsFinalized = true
	analyzer.flushPendingMetadataTargets()
	analyzer.applyInitialRefinement(analyzer.initial.ResolveLocals())
	analyzer.refreshGlobalStringConstants()
	analyzer.refreshLocalDeclarations()
	for _, local := range analyzer.localDeclarations {
		if analyzer.loader.RepeatedSources[local.at.File] > 1 {
			analyzer.initial.InvalidateLoaderFact(local.owner, local.name, false)
		}
	}
	analyzer.checkIncrementExpressions(bodies)
	for name := range analyzer.functionNames {
		if analyzer.runtimeFunctionOverrideDenied(name) {
			delete(analyzer.functionNames, name)
		}
	}
	for name := range analyzer.symbols.AmbiguousNames() {
		if analyzer.runtimeFunctionOverrideDenied(name) {
			analyzer.symbols.ClearAmbiguous(name)
		}
	}
	if !project.SourcesComplete() {
		analyzer.symbols.MarkIncomplete()
		analyzer.syncSymbolResult()
	}
	analyzer.bindDefaults()
	analyzer.refreshArguments()
	analyzer.markConstantExpressionExclusions(project)
	analyzer.checkNameTables()
	analyzer.validateLazy(project, analyzer.loader.Lazy)
	analyzer.resolveReferences()
	analyzer.runDefaults()
	analyzer.markBuiltinArgumentExclusions(project)
	analyzer.markMetadataIgnoredExpressionSites(project)
	analyzer.resolveExpressionReferences()
	analyzer.filterRuntimeChecksAfterConstructionFailure(project)
	analyzer.filterMetadataIgnoredRuntimeEffects()
	if analyzer.names.VariableKnown() {
		analyzer.result.Candidates = append(analyzer.result.Candidates, CheckJumps(analyzer.result.Jumps)...)
	}
	if analyzer.names.FunctionKnown() {
		var calls []model.CallReference
		for _, call := range analyzer.result.Calls {
			name := analyzer.names.Function(call.Target)
			if call.TargetDefined || call.Target != model.TrimSyntaxSpace(call.Target, model.DefaultSyntaxPolicy()) || (!config.Builtins[name] && !availableCallableBuiltin(name, config.Engine)) {
				calls = append(calls, call)
			}
		}
		analyzer.result.Candidates = append(
			analyzer.result.Candidates,
			contracts.CheckCalls(calls, strings.EqualFold(strings.TrimSpace(config.World), "closed") && analyzer.sourcesComplete)...,
		)
		functions := make(map[string]bool, len(analyzer.result.Functions))
		for _, function := range analyzer.result.Functions {
			functions[analyzer.names.FunctionDefinitionOrFunction(function.Name)] = true
		}
		for name := range analyzer.functionNames {
			functions[name] = true
		}

		builtins := make(map[string]bool)
		for _, name := range contracts.CallableBuiltinsForEngine(config.Engine) {
			builtins[name] = true
		}
		for name, enabled := range config.Builtins {
			if enabled {
				builtins[analyzer.names.Function(name)] = true
			}
		}
		labels := make(map[model.StatementID][]string)
		for _, label := range analyzer.result.Labels {
			labels[label.Body] = append(labels[label.Body], label.Name)
		}
		for _, label := range analyzer.symbols.PossibleLabels() {
			labels[label.Body] = append(labels[label.Body], label.Name)
		}
		labelPrefixes := make(map[model.StatementID]symbols.LabelPrefixIndex, len(labels))
		for body, names := range labels {
			labelPrefixes[body] = analyzer.names.NewLabelPrefixIndex(names)
		}
		analyzer.result.Candidates = append(
			analyzer.result.Candidates,
			checkFormReferences(
				analyzer.result.Forms, functions, builtins,
				strings.EqualFold(strings.TrimSpace(config.World), "closed") && analyzer.sourcesComplete,
				analyzer.names.Function,
				func(index int, reference model.FormReference) bool {
					return labelPrefixes[analyzer.formBodies[index]].MayHavePrefix(reference.Prefix)
				},
			)...,
		)

	}
	filterConditionalCandidates(project, &analyzer.result)
	filterUncertainScopeCandidates(analyzer.uncertainLocations, &analyzer.result)
	for _, candidate := range analyzer.result.Candidates {
		if candidate.Code == "ERA176" {
			if analyzer.result.InvalidFunctionHeaders == nil {
				analyzer.result.InvalidFunctionHeaders = make(map[model.Location]bool)
			}
			analyzer.result.InvalidFunctionHeaders[candidate.At] = true
		}
	}
	if globals := analyzer.symbols.ConditionalGlobals(); len(globals) != 0 {
		analyzer.result.ConditionalGlobals = globals
	}
	if locals := analyzer.symbols.ConditionalLocals(); len(locals) != 0 {
		analyzer.result.ConditionalLocals = locals
	}
	OrderResults(&analyzer.result)
	return analyzer.result
}

// Preserve evaluation order within each source line and each statement.
// This also orders synthetic parse failures collected from a map.
func OrderResults(result *model.SemanticResult) {
	slices.SortStableFunc(result.Candidates, func(a, b model.DiagnosticCandidate) int {
		if a.At.File != b.At.File {
			return strings.Compare(a.At.File, b.At.File)
		}
		return cmp.Compare(a.At.Line, b.At.Line)
	})
	slices.SortStableFunc(result.RuntimeChecks, func(a, b model.RuntimeDiagnostic) int { return cmp.Compare(a.Statement, b.Statement) })
	slices.SortFunc(result.RuntimeEffects, func(left, right model.RuntimeEffect) int {
		if left.Statement != right.Statement {
			return int(left.Statement) - int(right.Statement)
		}
		if left.Site != right.Site {
			return int(left.Site) - int(right.Site)
		}
		return int(left.Family) - int(right.Family)
	})
}
