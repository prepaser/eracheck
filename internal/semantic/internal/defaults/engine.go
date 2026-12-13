package defaults

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/initial"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func (e *Engine) Analyze() Report {
	defer func() { e.headerNames = nil }()
	e.loaderUnknown = map[string]bool{}
	if e.Initial != nil {
		if runtime, ok := e.Initial.(interface{ SetLoaderRuntime(string, model.TriState) }); ok {
			runtime.SetLoaderRuntime(e.Config.Engine, e.Loader.Runtime.SPCharacters)
		}
		if runtime, ok := e.Initial.(interface{ SetLoaderIgnoreTripleSymbol(model.TriState) }); ok {
			runtime.SetLoaderIgnoreTripleSymbol(e.Loader.Runtime.SystemIgnoreTripleSymbol)
		}
		if sizes, ok := e.Initial.(interface{ SetLoaderVariableSizeFacts(model.VariableSizeFacts) }); ok {
			sizes.SetLoaderVariableSizeFacts(e.Loader.VariableSizeFacts)
		}
		e.loaderConstants = e.Initial.MetadataConstants("", e.Facts.GlobalConstants, nil)
	} else {
		e.loaderConstants = cloneInts(e.Facts.GlobalConstants)
	}
	functions := e.Functions
	if len(functions) == 0 && e.Symbols != nil {
		functions = e.Symbols.Functions()
	}
	e.markAmbiguousLoaderOrder(functions)
	report := Report{}
	if e.uncertainSourceOpaque {
		e.markOpaqueSourceMutations()
	}
	for _, function := range e.uncertainHeaders {
		if e.headerNeverReduced(function) {
			continue
		}
		e.recordUncertainLoaderMutations(&report, function)
		for _, source := range function.Header.Subnames {
			if loaderExpressionMayMutate(source) && e.sourceMayChangeLoaderResource(source) {
				if widening, ok := e.Initial.(interface{ MarkLoaderResourcesOrderUnknown() }); ok {
					widening.MarkLoaderResourcesOrderUnknown()
				}
			}
		}
		for _, parameter := range function.Header.Parameters {
			for _, source := range []string{parameter.Term, parameter.Default} {
				if source != "" && loaderExpressionMayMutate(source) && e.sourceMayChangeLoaderResource(source) {
					if widening, ok := e.Initial.(interface{ MarkLoaderResourcesOrderUnknown() }); ok {
						widening.MarkLoaderResourcesOrderUnknown()
					}
				}
			}
		}
	}
	e.loaderPersistentUnknown = make(map[string]bool, len(e.loaderUnknown))
	for name := range e.loaderUnknown {
		e.loaderPersistentUnknown[name] = true
	}
	for index := range functions {
		e.headerNames = nil
		function := functions[index]
		if len(function.Header.Subnames) == 0 && len(function.Header.Parameters) == 0 {
			continue
		}
		if e.Policy.EventFunctionKnown(function.Name) && e.Policy.EventFunction(function.Name) {
			continue
		}
		if len(function.Header.Subnames) > 0 {
			status := e.preflightHeaderCalls(&report, function, true)
			if status != headerInvalid && function.Definite && !function.Ambiguous {
				report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", "function subname list cannot be parsed by the reference runtime"))
			}
			continue
		}
		if !e.Policy.EventFunctionKnown(function.Name) && contracts.EventFunction(strings.ToUpper(strings.TrimSpace(function.Name))) {
			e.recordUncertainLoaderMutations(&report, function)
			continue
		}
		if !function.Definite || function.Ambiguous {
			e.recordUncertainLoaderMutations(&report, function)
		}
		scope := e.scope(function.Name, function.At.File)
		e.headerNames = e.selectedHeaderNames(function.Header)
		var constants map[string]int
		if headerNeedsNumericConstants(function.Header) {
			constants = e.compiletimeConstants(scope, e.Facts.GlobalConstants)
			for name, value := range e.scopeFacts(scope).Constants {
				if e.headerNames == nil {
					constants[name] = value
				} else if _, selected := e.headerNames[name]; selected {
					constants[name] = value
				}
			}
		}
		if status := e.preflightHeaderCalls(&report, function, false); status != headerValid {
			if status == headerUnknown {
				remaining := function
				remaining.Header.Subnames = nil
				e.recordUncertainLoaderMutations(&report, remaining)
			}
			continue
		}
		if e.Config.AnalysisLevel != model.AnalysisLevelLight {
			report.Candidates = append(report.Candidates, contracts.CheckFunctionParameterRanks(function.At, function.Header.Parameters)...)
		}
		for i, parameter := range function.Header.Parameters {
			fault := e.parameterFault(function.Name, parameter.Term, constants)
			if fault == "" {
				fault = e.formalMetadataArithmeticFault(function.Name, parameter.Term, constants)
			}
			if fault != "" {
				report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", fmt.Sprintf("function argument %d subscript has %s", i+1, fault)))
			}
			status := headerValid
			if function.Definite && !function.Ambiguous && e.Policy.VariableKnown() && formalTermMayMutate(parameter.Term) {
				status = e.replayFormalTerm(&report, function, parameter.Term, constants)
			}
			if fault != "" {
				break
			}
			if e.Policy.VariableKnown() && function.Definite && !function.Ambiguous {
				issues := contracts.CheckFunctionParameterExtent(function.At, parameter, i, func(variable string, dimension int, source string) (int, bool) {
					value, known := expr.Evaluate(source, constants, e.Policy.Variable, e.resolveIntegerCall)
					return value, known
				})
				if len(issues) > 0 {
					if status == headerValid {
						report.Candidates = append(report.Candidates, issues...)
					}
					break
				}
			}
			if status == headerInvalid {
				break
			}
			if status == headerUnknown {
				remaining := function
				remaining.Header.Subnames = nil
				remaining.Header.Parameters = append([]model.FunctionParameter(nil), function.Header.Parameters[i:]...)
				remaining.Header.Parameters[0].Term = ""
				e.recordUncertainLoaderMutations(&report, remaining)
				break
			}
			if parameter.Constant {
				break
			}
			if parameter.Default != "" {
				status := e.validateDefault(&report, function, i, parameter.Default, parameter, constants)
				if status != headerValid {
					if status == headerUnknown {
						remaining := function
						remaining.Header.Subnames = nil
						remaining.Header.Parameters = function.Header.Parameters[i+1:]
						e.recordUncertainLoaderMutations(&report, remaining)
					}
					break
				}
			}
		}
	}
	return report
}

func (e *Engine) markAmbiguousLoaderOrder(functions []model.FunctionSymbol) {
	if !e.Loader.SourceOrderAmbiguous {
		return
	}
	targetsByFile := map[string]map[string]bool{}
	allByFile := map[string]bool{}
	resourcesByFile := map[string]bool{}
	collect := func(functionName, file, source string) {
		if e.sourceMayChangeLoaderResource(source) {
			resourcesByFile[file] = true
		}
		targets := targetsByFile[file]
		if targets == nil {
			targets = map[string]bool{}
			targetsByFile[file] = targets
		}
		store := model.NewExprStore()
		id, ok := model.ParseExpression(&store, source)
		if !ok {
			allByFile[file] = true
			return
		}
		for _, mutation := range e.loaderMutations(functionName, &store, id, e.loaderConstants) {
			if mutation.Name != "" {
				targets[e.Policy.Variable(mutation.Name)] = true
			} else if mutation.Invalidate {
				allByFile[file] = true
			}
		}
		for name := range e.recordExpressionMutationTargets(&store, id) {
			targets[e.Policy.Variable(name)] = true
		}
		if e.collectHiddenLoaderTargets(&store, id, targets) {
			allByFile[file] = true
		}
	}
	for _, function := range functions {
		if e.headerNeverReduced(function) {
			continue
		}
		file := model.NormalizeLazyPath("", function.At.File)
		for _, source := range function.Header.Subnames {
			if loaderExpressionMayMutate(source) {
				collect(function.Name, file, source)
			}
		}
		for _, parameter := range function.Header.Parameters {
			if formalTermMayMutate(parameter.Term) {
				collect(function.Name, file, parameter.Term)
				if e.formalTermHasOpaqueCall(parameter.Term) {
					allByFile[file] = true
					resourcesByFile[file] = true
				}
			}
			if parameter.Default != "" && loaderExpressionMayMutate(parameter.Default) {
				collect(function.Name, file, parameter.Default)
			}
		}
	}
	destinations := make(map[string]bool)
	for _, function := range functions {
		destinations[model.NormalizeLazyPath("", function.At.File)] = true
	}
	targetCounts := make(map[string]int)
	for _, targets := range targetsByFile {
		for name := range targets {
			targetCounts[name]++
		}
	}
	for name := range targetCounts {
		if !e.loaderOrderTargetEligible(name) {
			delete(targetCounts, name)
		}
	}
	e.loaderTargetCounts = targetCounts
	e.loaderTargetsByFile = targetsByFile
	for destination := range destinations {
		if len(allByFile) > 1 || len(allByFile) == 1 && !allByFile[destination] {
			e.loaderUnknownFileAll[destination] = true
		}
	}
	if widening, ok := e.Initial.(interface{ MarkLoaderResourcesOrderUnknown() }); ok {
		for sourceFile := range resourcesByFile {
			if len(destinations) > 1 || len(destinations) == 1 && !destinations[sourceFile] {
				widening.MarkLoaderResourcesOrderUnknown()
				break
			}
		}
	}
}

func (e *Engine) loaderOrderTargetEligible(name string) bool {
	if _, exists := e.loaderConstants[name]; !exists {
		return false
	}
	return e.loaderNameMutable(name)
}

func (e *Engine) loaderNameMutable(name string) bool {
	if spec, ok := contracts.SystemVariable(name); ok && systemCompiletimeConstant(spec) {
		return false
	}
	if e.Symbols != nil {
		if global, ok := e.Symbols.Global(name); ok && global.Constant {
			return false
		}
	}
	return true
}

func (e *Engine) markOpaqueSourceMutations() {
	invalidator, _ := e.Initial.(interface {
		InvalidateLoaderFact(functionName, name string, global bool)
	})
	markGlobal := func(name string) {
		if !e.loaderNameMutable(name) {
			return
		}
		e.loaderUnknown[name] = true
		if invalidator != nil {
			invalidator.InvalidateLoaderFact("", name, true)
		}
	}
	for name := range e.loaderConstants {
		markGlobal(name)
	}
	if e.Symbols != nil {
		for _, global := range e.Symbols.Globals() {
			if !global.Constant {
				markGlobal(e.Policy.Variable(global.Name))
			}
		}
		if invalidator != nil {
			for _, variable := range e.Symbols.Variables() {
				if variable.Scope != model.VariableGlobal && !variable.Constant {
					invalidator.InvalidateLoaderFact(variable.Function, e.Policy.Variable(variable.Name), false)
				}
			}
		}
	}
	if widening, ok := e.Initial.(interface{ MarkLoaderResourcesOrderUnknown() }); ok {
		widening.MarkLoaderResourcesOrderUnknown()
	}
}

func (e *Engine) collectHiddenLoaderTargets(store *model.ExprStore, id model.ExprID, targets map[string]bool) bool {
	return e.collectHiddenLoaderTargetsDepth(store, id, targets, 0)
}

func (e *Engine) collectHiddenLoaderTargetsDepth(store *model.ExprStore, id model.ExprID, targets map[string]bool, depth int) bool {
	if depth > 64 {
		return true
	}
	node, ok := store.Node(id)
	if !ok {
		return true
	}
	if node.Kind == model.ExprString && node.FormattedDynamic() {
		return true
	}
	if node.Kind == model.ExprUnary {
		op := store.Symbol(node.Symbol())
		if op == "++" || op == "--" || op == "++post" || op == "--post" {
			if target, found := store.Node(node.Left); found && (target.Kind == model.ExprName || target.Kind == model.ExprArray) && !e.loaderMutationNameCertain(store.Symbol(target.Symbol())) {
				return true
			}
		}
	}
	if node.Kind == model.ExprCall {
		name := e.Policy.Function(store.Symbol(node.Symbol()))
		spec, known := contracts.BuiltinView(name)
		if !known || spec.Name != name || spec.MethodSupport != contracts.BuiltinModeled || !contracts.BuiltinMethodSemanticsAvailable(spec, e.Config.Engine) || e.Config.Builtins[name] || e.userFunctionMayBind(name) {
			return true
		}
		args := store.Args(node)
		if name == "SETVAR" || name == "VARSETEX" || name == "GETVAR" || name == "GETVARS" {
			if len(args) == 0 {
				return true
			}
			target, exists := store.Node(args[0])
			if !exists || target.Kind != model.ExprString || target.FormattedDynamic() {
				return true
			}
			targetStore := model.NewExprStore()
			targetID, parsed := model.ParseExpression(&targetStore, store.Symbol(target.Symbol()))
			if !parsed {
				return true
			}
			if name == "SETVAR" || name == "VARSETEX" {
				parsedTarget, exists := targetStore.Node(targetID)
				if !exists || parsedTarget.Kind != model.ExprName && parsedTarget.Kind != model.ExprArray || !e.loaderMutationNameCertain(targetStore.Symbol(parsedTarget.Symbol())) {
					return true
				}
			}
			for name := range e.recordExpressionMutationTargets(&targetStore, targetID) {
				targets[e.Policy.Variable(name)] = true
			}
			if e.collectHiddenLoaderTargetsDepth(&targetStore, targetID, targets, depth+1) {
				return true
			}
		}
	}
	for _, child := range expressionChildren(store, node) {
		if e.collectHiddenLoaderTargetsDepth(store, child, targets, depth+1) {
			return true
		}
	}
	return false
}

func (e *Engine) loaderMutationNameCertain(raw string) bool {
	base, owner, qualified := symbols.SplitQualifiedLocal(raw)
	if !qualified {
		base = raw
	}
	if _, known := e.Policy.Runtime().Normalize(model.NameVariables, base); !known {
		return false
	}
	if qualified {
		_, known := e.Policy.Runtime().Normalize(model.NameFunctions, owner)
		return known
	}
	return true
}

func (e *Engine) Bind() Report {
	report := Report{}
	e.checkAllPrivateCollisions(&report)
	if !e.Policy.VariableKnown() {
		return report
	}
	for index, function := range e.Functions {
		if !function.Definite || function.Ambiguous {
			continue
		}
		start := len(report.BindingUpdates)
		e.Functions[index] = e.bindParameters(&report, function, e.scope(function.Name, function.At.File))
		for i := start; i < len(report.BindingUpdates); i++ {
			report.BindingUpdates[i].FunctionIndex = index
		}
	}
	return report
}

func (e *Engine) Light() Report {
	report := Report{}
	if model.AnalysisPolicyFor(e.Config.AnalysisLevel).Level != model.AnalysisLevelLight {
		return report
	}
	for _, function := range e.Functions {
		if !function.Definite || function.Ambiguous || len(function.Header.Parameters) == 0 {
			continue
		}
		scope := e.scope(function.Name, function.At.File)
		constants := e.Facts.GlobalConstants
		if scoped, known := e.Facts.Scopes[symbols.ScopeKey{Owner: scope.Owner, Path: scope.Path}]; known {
			constants = scoped.Constants
		}
		e.checkLightParameters(&report, function, scope, constants)
	}
	return report
}

func (e *Engine) checkAllPrivateCollisions(report *Report) {
	if !e.Policy.VariableKnown() || e.Symbols == nil {
		return
	}
	definite := map[string]bool{}
	for _, function := range e.Functions {
		if function.Definite && !function.Ambiguous {
			definite[e.Policy.FunctionDefinitionOrFunction(function.Name)] = true
		}
	}
	for _, variable := range e.Symbols.Variables() {
		if !variable.Private || variable.Scope == model.VariableGlobal || variable.Name == "" || variable.Count == 0 {
			continue
		}
		owner := e.Policy.FunctionDefinitionOrFunction(variable.Function)
		if owner == "" || !definite[owner] {
			continue
		}
		global, known := e.Symbols.Global(variable.Name)
		if !known || !global.Known || global.Count != 1 {
			continue
		}
		if declaration, known := e.Symbols.Declaration(variable.Name); known && !e.Policy.DefinitelyEqualVariable(variable.Name, declaration.Name) {
			continue
		}
		report.Candidates = append(report.Candidates, diagnostic(variable.At, "ERA170", fmt.Sprintf("function-local variable name %q is already used by a global variable", variable.Name)))
	}
}

func (e *Engine) checkLightParameters(report *Report, function model.FunctionSymbol, scope Scope, constants map[string]int) {
	parameters := append([]model.FunctionParameter(nil), function.Header.Parameters...)
	constant := func(name string) bool {
		name = e.Policy.Variable(name)
		if e.Symbols != nil {
			if variable, status := e.Symbols.Variable(scope.Owner, scope.Path, name); status == symbols.LookupKnown && variable.Count <= 1 {
				return variable.Constant
			}
			if global, ok := e.Symbols.Global(name); ok {
				return global.Count == 1 && global.Known && global.Constant
			}
		}
		if _, ok := e.Facts.GlobalConstants[name]; ok {
			return true
		}
		if spec, ok := contracts.SystemVariable(name); ok {
			return systemCompiletimeConstant(spec)
		}
		return e.Policy.VariableKnown() && name == "ITEMPRICE"
	}
	builtin := func(name string) bool {
		name = e.Policy.Function(name)
		if e.userFunctionMayBind(name) {
			return false
		}
		spec, ok := contracts.BuiltinView(name)
		return ok && spec.MethodSupport == contracts.BuiltinModeled && spec.Foldable && contracts.BuiltinMethodSemanticsAvailable(spec, e.Config.Engine)
	}
	for index := range parameters {
		parameters[index].DefaultTypeKnown = false
		if _, _, status := e.binding(scope, parameters[index]); status == LookupUnknown {
			parameters[index].BindingUnknown = true
		}
	}
	stringIndex := contracts.StringIndexContractWithDeclarationsAndAliases(e.Loader.CSVNameTables, e.Loader.ERDNameTables, e.declarationFor(function.Name), e.Loader.Aliases, e.Config.Engine)
	report.Candidates = append(report.Candidates, contracts.CheckFunctionParametersWithConstantLookupAndBuiltinForEngineAndStringIndex(function.At, parameters, constant, builtin, e.Config.Engine, stringIndex)...)
}

func headerConstructionDiagnostic(at model.Location, name string) model.DiagnosticCandidate {
	if name == "" {
		return diagnostic(at, "ERA176", "consecutive unary operators are not allowed")
	}
	return diagnostic(at, "ERA176", fmt.Sprintf("increment or decrement of CONST %q", name))
}

func diagnostic(at model.Location, code, message string) model.DiagnosticCandidate {
	return model.DiagnosticCandidate{At: at, Code: code, Message: message}
}

func (e *Engine) scope(owner, path string) Scope {
	return Scope{Owner: e.Policy.FunctionDefinitionOrFunction(owner), Path: model.NormalizeLazyPath("", path)}
}

func (e *Engine) scopeFacts(scope Scope) ScopeFacts {
	return e.Facts.Scopes[symbols.ScopeKey{Owner: scope.Owner, Path: scope.Path}]
}

func (e *Engine) compiletimeConstants(scope Scope, source map[string]int) map[string]int {
	var result map[string]int
	if e.headerNames == nil {
		result = cloneInts(source)
	} else {
		result = make(map[string]int, len(e.headerNames))
		for name := range e.headerNames {
			if value, ok := source[name]; ok {
				result[name] = value
			}
		}
	}
	for name, value := range map[string]int{"__INT_MAX__": expr.MaxInteger(), "__INT_MIN__": expr.MinInteger()} {
		key := e.Policy.Variable(name)
		if e.headerNames != nil {
			if _, selected := e.headerNames[key]; !selected {
				continue
			}
		}
		if _, exists := result[key]; !exists {
			result[key] = value
		}
	}
	return result
}

func (e *Engine) metadataConstants(functionName string, constants map[string]int) map[string]int {
	var result map[string]int
	if e.Initial == nil {
		result = cloneInts(constants)
	} else if selected, ok := e.Initial.(interface {
		MetadataConstantsFor(string, map[string]int, map[string]int, map[string]struct{}) map[string]int
	}); ok && e.headerNames != nil {
		result = selected.MetadataConstantsFor(functionName, constants, e.loaderConstants, e.headerNames)
	} else {
		result = e.Initial.MetadataConstants(functionName, constants, e.loaderConstants)
	}
	file, hasFile := e.loaderFunctionFile(functionName)
	for name := range result {
		if e.loaderIsUnknown(file, hasFile, name) {
			delete(result, name)
		}
	}
	return result
}

func (e *Engine) loaderFunctionFile(functionName string) (string, bool) {
	if e.Symbols == nil || functionName == "" {
		return "", false
	}
	function, ok := e.Symbols.Function(functionName)
	if !ok {
		return "", false
	}
	return model.NormalizeLazyPath("", function.Symbol.At.File), true
}

func (e *Engine) loaderIsUnknown(file string, hasFile bool, name string) bool {
	if !hasFile {
		return e.loaderUnknown[name]
	}
	if e.loaderKnownByFile[file][name] {
		return false
	}
	if e.loaderPersistentUnknown[name] {
		return true
	}
	if e.loaderUnknown[name] {
		return true
	}
	if count := e.loaderTargetCounts[name]; count > 1 || count == 1 && !e.loaderTargetsByFile[file][name] {
		return true
	}
	if !e.loaderUnknownFileAll[file] {
		return false
	}
	if _, exists := e.loaderConstants[name]; exists && e.loaderOrderTargetEligible(name) {
		return true
	}
	if e.Symbols != nil {
		if global, ok := e.Symbols.Global(name); ok && !global.Constant {
			return true
		}
	}
	return false
}

func (e *Engine) forEachLoaderUnknown(functionName string, visit func(string)) {
	file, hasFile := e.loaderFunctionFile(functionName)
	emit := func(name string) {
		if e.loaderIsUnknown(file, hasFile, name) {
			visit(name)
		}
	}
	for name := range e.loaderUnknown {
		emit(name)
	}
	if !hasFile {
		return
	}
	for name := range e.loaderTargetCounts {
		emit(name)
	}
	if e.loaderUnknownFileAll[file] {
		for name := range e.loaderConstants {
			emit(name)
		}
		for _, global := range e.Symbols.Globals() {
			if !global.Constant {
				emit(e.Policy.Variable(global.Name))
			}
		}
	}
}

func (e *Engine) recordUncertainLoaderMutations(report *Report, function model.FunctionSymbol) {
	if e.headerNeverReduced(function) {
		return
	}
	invalidateInitial := func(name string) {
		if e.Initial == nil {
			return
		}
		if invalidator, ok := e.Initial.(interface {
			InvalidateLoaderFact(functionName, name string, global bool)
		}); ok {
			// An uncertain header can shadow either a global or a local
			// declaration with the same folded name. Clearing both keeps the
			// next replay from recovering a stale exact fact.
			invalidator.InvalidateLoaderFact(function.Name, name, false)
			invalidator.InvalidateLoaderFact(function.Name, name, true)
			return
		}
		if invalidator, ok := e.Initial.(interface {
			Invalidate(functionName, name string, global bool)
		}); ok {
			invalidator.Invalidate(function.Name, name, false)
			invalidator.Invalidate(function.Name, name, true)
		}
	}
	mark := func(source string) {
		file := model.NormalizeLazyPath("", function.At.File)
		clearKnown := func(name string) {
			if known := e.loaderKnownByFile[file]; known != nil {
				delete(known, name)
			}
		}
		if e.Initial != nil && e.sourceMayChangeLoaderResource(source) {
			if widening, ok := e.Initial.(interface{ MarkLoaderResourcesUnknown() }); ok {
				widening.MarkLoaderResourcesUnknown()
			}
		}
		if strings.Contains(source, `@"`) {
			// Formatted interpolations are opaque to the defaults expression
			// tree. An uncertain header may evaluate any mutable value while
			// rendering one, so keep every loader constant non-exact.
			for name := range e.loaderConstants {
				if !e.loaderOrderTargetEligible(name) {
					continue
				}
				e.loaderUnknown[name] = true
				clearKnown(name)
				invalidateInitial(name)
			}
		}
		store := model.NewExprStore()
		id, ok := model.ParseExpression(&store, source)
		invalidatesAll := !ok
		for _, mutation := range e.loaderMutations(function.Name, &store, id, e.loaderConstants) {
			if mutation.Name != "" {
				name := e.Policy.Variable(mutation.Name)
				if !e.loaderNameMutable(name) {
					continue
				}
				e.loaderUnknown[name] = true
				clearKnown(name)
				invalidateInitial(name)
			} else if mutation.Invalidate {
				invalidatesAll = true
			}
		}
		knownTargets := e.recordExpressionMutationTargets(&store, id)
		if e.collectHiddenLoaderTargets(&store, id, knownTargets) {
			invalidatesAll = true
		}
		for name := range knownTargets {
			name = e.Policy.Variable(name)
			if !e.loaderNameMutable(name) {
				continue
			}
			e.loaderUnknown[name] = true
			clearKnown(name)
			invalidateInitial(name)
		}
		if invalidatesAll {
			for name := range e.loaderConstants {
				if !e.loaderOrderTargetEligible(name) {
					continue
				}
				e.loaderUnknown[name] = true
				clearKnown(name)
				invalidateInitial(name)
			}
			if e.Symbols != nil {
				for _, global := range e.Symbols.Globals() {
					if !global.Constant {
						name := e.Policy.Variable(global.Name)
						e.loaderUnknown[name] = true
						clearKnown(name)
						invalidateInitial(name)
					}
				}
			}
		}
	}
	for _, source := range function.Header.Subnames {
		if loaderExpressionMayMutate(source) {
			mark(source)
		}
	}
	for _, parameter := range function.Header.Parameters {
		if formalTermMayMutate(parameter.Term) {
			mark(parameter.Term)
			if e.formalTermHasOpaqueCall(parameter.Term) {
				e.widenFormalMutations(report, function.Name)
			}
		}
		if parameter.Default != "" && loaderExpressionMayMutate(parameter.Default) {
			mark(parameter.Default)
		}
	}
}

func (e *Engine) sourceMayChangeLoaderResource(source string) bool {
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, source)
	if !ok {
		return true
	}
	return e.expressionMayChangeLoaderResource(&store, id)
}

func (e *Engine) expressionMayChangeLoaderResource(store *model.ExprStore, id model.ExprID) bool {
	var visit func(*model.ExprStore, model.ExprID, int) bool
	visit = func(currentStore *model.ExprStore, current model.ExprID, depth int) bool {
		if depth > 64 {
			return true
		}
		node, exists := currentStore.Node(current)
		if !exists {
			return true
		}
		if node.FormattedDynamic() {
			return true
		}
		if node.Kind == model.ExprCall {
			name := e.Policy.Function(currentStore.Symbol(node.Symbol()))
			spec, known := contracts.BuiltinView(name)
			if !known || spec.Name != name || spec.MethodSupport != contracts.BuiltinModeled || !contracts.BuiltinMethodSemanticsAvailable(spec, e.Config.Engine) || e.Config.Builtins[name] || e.userFunctionMayBind(name) {
				return true
			}
			if spec.Writes&contracts.EffectResources != 0 {
				return true
			}
			switch name {
			case "XML_DOCUMENT", "XML_RELEASE", "DT_CREATE", "DT_RELEASE", "DT_FROMXML",
				"MAP_CREATE", "MAP_RELEASE", "GCREATE", "GCREATEFROMFILE", "GDISPOSE", "GLOAD":
				return true
			case "GETVAR", "GETVARS", "SETVAR", "VARSETEX":
				args := currentStore.Args(node)
				if len(args) == 0 {
					return true
				}
				target, ok := currentStore.Node(args[0])
				if !ok || target.Kind != model.ExprString || target.FormattedDynamic() {
					return true
				}
				targetStore := model.NewExprStore()
				targetID, parsed := model.ParseExpression(&targetStore, currentStore.Symbol(target.Symbol()))
				if !parsed || visit(&targetStore, targetID, depth+1) {
					return true
				}
			}
		}
		for _, child := range expressionChildren(currentStore, node) {
			if visit(currentStore, child, depth+1) {
				return true
			}
		}
		return false
	}
	return visit(store, id, 0)
}

func (e *Engine) recordExpressionMutationTargets(store *model.ExprStore, id model.ExprID) map[string]bool {
	targets := map[string]bool{}
	var visit func(model.ExprID)
	visit = func(current model.ExprID) {
		node, ok := store.Node(current)
		if !ok {
			return
		}
		if node.Kind == model.ExprUnary {
			op := store.Symbol(node.Symbol())
			if op == "++" || op == "--" || op == "++post" || op == "--post" {
				if child, childOK := store.Node(node.Left); childOK && (child.Kind == model.ExprName || child.Kind == model.ExprArray) {
					targets[e.Policy.Variable(store.Symbol(child.Symbol()))] = true
				}
			}
		}
		for _, child := range expressionChildren(store, node) {
			visit(child)
		}
	}
	visit(id)
	return targets
}

type headerValidation uint8

const (
	headerValid headerValidation = iota
	headerInvalid
	headerUnknown
)

func (e *Engine) preflightHeaderCalls(report *Report, function model.FunctionSymbol, subnames bool) headerValidation {
	check := func(index int, source, description string) headerValidation {
		if source == "" {
			return headerValid
		}
		parsed := model.NewExprStore()
		if root, ok := model.ParseExpression(&parsed, source); ok {
			if status := e.orderedHeaderConstruction(report, function, &parsed, root, root, index, description, subnames); status != headerValid {
				return status
			}
		}
		if name, invalid := e.headerConstructionIssue(function, source); invalid {
			report.Candidates = append(report.Candidates, headerConstructionDiagnostic(function.At, name))
			return headerInvalid
		}
		store := model.NewExprStore()
		id, ok := model.ParseExpression(&store, source)
		if !ok {
			prefix := fmt.Sprintf("%s %d", description, index+1)
			if description == "function argument" {
				prefix += " subscript"
			}
			if model.ExpressionHasUnexpectedTrailingSource(source) {
				report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", prefix+" has unexpected trailing source"))
				return headerInvalid
			}
			if model.ExpressionContainsNativeInvalidNumericLiteral(source) || numericDefaultSyntax(source) {
				report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", prefix+" has an invalid numeric expression"))
				return headerInvalid
			}
			return headerUnknown
		}
		if e.uncertainBuiltinBinding(&store, id) {
			return headerUnknown
		}
		var warnings []model.DiagnosticCandidate
		name, reason := e.invalidCall(&store, id, function.Name, false, true, &warnings)
		if name == "" {
			return headerValid
		}
		if subnames && reason == "undefined method" {
			return headerUnknown
		}
		report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", fmt.Sprintf("%s %d has an invalid %q call: %s", description, index+1, name, reason)))
		return headerInvalid
	}
	if subnames {
		if len(function.Header.Subnames) != 0 {
			return check(0, function.Header.Subnames[0], "function subname")
		}
		return headerValid
	}
	for index, parameter := range function.Header.Parameters {
		if parameter.Assignable && parameter.Name != "" && function.Definite && !function.Ambiguous && e.Policy.VariableKnown() && e.Symbols != nil {
			scope := e.scope(function.Name, function.At.File)
			_, _, status := e.binding(scope, parameter)
			if status == LookupUnknown {
				return headerUnknown
			}
			if status == LookupAbsent {
				if !e.SourcesComplete || !strings.EqualFold(strings.TrimSpace(e.Config.World), "closed") || e.unknownParameter(scope, parameter) {
					return headerUnknown
				}
				if _, exists := e.Symbols.Function(parameter.Name); exists {
					return headerUnknown
				}
				if _, exists := contracts.Builtin(parameter.Name); exists {
					return headerUnknown
				}
				if _, exists := contracts.SystemVariable(parameter.Name); exists {
					return headerUnknown
				}
				return headerInvalid
			}
		}
		term := parameter.Term
		if parameter.Assignable && !parameter.Indexed {
			term = parameter.Name
		}
		if status := check(index, term, "function argument"); status != headerValid {
			return status
		}
		if status := check(index, parameter.Default, "default value for argument"); status != headerValid {
			return status
		}
	}
	return headerValid
}

func (e *Engine) headerNeverReduced(function model.FunctionSymbol) bool {
	return len(function.Header.Subnames) != 0 || e.Policy.EventFunctionKnown(function.Name) && e.Policy.EventFunction(function.Name)
}

func (e *Engine) validateDefault(report *Report, function model.FunctionSymbol, index int, source string, parameter model.FunctionParameter, constants map[string]int) (status headerValidation) {
	if function.Definite && !function.Ambiguous && e.Policy.VariableKnown() && loaderExpressionMayMutate(source) {
		defer func() {
			if status == headerUnknown {
				uncertain := function
				uncertain.Header.Subnames = nil
				uncertain.Header.Parameters = []model.FunctionParameter{{Default: source}}
				e.recordUncertainLoaderMutations(report, uncertain)
				return
			}
			outcome := e.applyLoaderMutation(report, function.Name, source, constants, true)
			if outcome.status == headerInvalid && status != headerInvalid {
				message := fmt.Sprintf("default value for argument %d is not a compile-time term", index+1)
				if outcome.fault != "" {
					message = fmt.Sprintf("default value for argument %d has %s", index+1, outcome.fault)
				}
				report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", message))
				status = headerInvalid
			} else if outcome.status == headerUnknown && status == headerValid {
				status = headerUnknown
			}
		}()
	}
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, source)
	if !ok {
		if model.ExpressionHasUnexpectedTrailingSource(source) {
			report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", fmt.Sprintf("default value for argument %d has unexpected trailing source", index+1)))
			return headerInvalid
		} else if numericDefaultSyntax(source) {
			report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", fmt.Sprintf("default value for argument %d has an invalid numeric expression", index+1)))
			return headerInvalid
		}
		return headerValid
	}
	uncertainBinding := e.uncertainBuiltinBinding(&store, id)
	if uncertainBinding {
		return headerUnknown
	}
	constants = e.defaultExpressionConstants(&store, id, constants)
	if fault := e.metadataArithmeticFault(function.Name, &store, id, e.metadataConstants(function.Name, constants)); fault != "" {
		report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", fmt.Sprintf("default value for argument %d has %s", index+1, fault)))
		return headerInvalid
	}
	compile := e.defaultCompiletimeVariables(function.Name, &store, id, constants)
	if !compile {
		if e.hasConditionalGlobal(function, &store, id) || e.unknownFormattedExpression(function.Name, &store, id, constants) || e.unknownDefaultSelector(function.Name, &store, id, constants) {
			return headerUnknown
		}
		report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", fmt.Sprintf("default value for argument %d is not a compile-time term", index+1)))
		return headerInvalid
	}
	var warnings []model.DiagnosticCandidate
	name, reason := e.invalidCall(&store, id, function.Name, true, false, &warnings)
	for _, warning := range warnings {
		warning.At = function.At
		report.Candidates = append(report.Candidates, warning)
	}
	if name != "" {
		report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", fmt.Sprintf("default value for argument %d has an invalid %q call: %s", index+1, name, reason)))
		return headerInvalid
	}
	if parameter.Ref || !parameter.Private && parameter.Name != "ARG" && parameter.Name != "ARGS" {
		return headerInvalid
	}
	stringType, typeKnown := parameter.DefaultString, parameter.DefaultTypeKnown
	if e.Lookup != nil {
		argument := e.Lookup(e.scope(function.Name, function.At.File), constants, true).Argument(function.Name, source)
		stringType, typeKnown = argument.ValueString, argument.ValueKnown
	} else if node, ok := store.Node(id); ok {
		switch node.Kind {
		case model.ExprInteger, model.ExprString:
			stringType, typeKnown = node.Kind == model.ExprString, true
		}
	}
	if !parameter.TypeKnown || !typeKnown {
		return headerUnknown
	}
	if stringType != parameter.String {
		report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", fmt.Sprintf("default value for argument %d has the wrong type", index+1)))
		return headerInvalid
	}
	return headerValid
}

func (e *Engine) unknownDefaultSelector(functionName string, store *model.ExprStore, id model.ExprID, constants map[string]int) bool {
	if e.Initial == nil {
		return false
	}
	node, ok := store.Node(id)
	if !ok {
		return false
	}
	if node.Kind == model.ExprArray {
		for index, argument := range store.Args(node) {
			selector, found := store.Node(argument)
			if !found {
				continue
			}
			if selector.Kind == model.ExprString && !selector.FormattedDynamic() {
				_, resolution := e.Initial.ResolveLoaderSelector(functionName, store.Symbol(node.Symbol()), index, store.Symbol(selector.Symbol()), false)
				if resolution == initial.SelectorUnknown {
					return true
				}
				continue
			}
			isString, known := e.Initial.LoaderExpressionType(functionName, store, argument)
			if known && isString && e.defaultCompiletimeVariables(functionName, store, argument, constants) && e.operatorCanFold(store, argument) && e.Lookup != nil {
				if folding, ok := e.Initial.(interface {
					LoaderFoldStatus(string, string, map[string]int) (initial.ConstructionState, string)
				}); ok {
					state, _ := folding.LoaderFoldStatus(functionName, ExpressionSource(store, argument), constants)
					if state == initial.ConstructionFault {
						continue
					}
				}
				if lookup := e.Lookup(e.scope(functionName, ""), constants, true); lookup != nil {
					if _, known := lookup.ConstantString(functionName, ExpressionSource(store, argument)); !known {
						return true
					}
				}
			}
		}
	}
	for _, child := range expressionChildren(store, node) {
		if e.unknownDefaultSelector(functionName, store, child, constants) {
			return true
		}
	}
	return false
}

func (e *Engine) hasConditionalGlobal(function model.FunctionSymbol, store *model.ExprStore, id model.ExprID) bool {
	if e.Symbols == nil {
		return false
	}
	node, ok := store.Node(id)
	if !ok {
		return false
	}
	if node.Kind == model.ExprName || node.Kind == model.ExprArray {
		name := e.Policy.Variable(store.Symbol(node.Symbol()))
		if e.Symbols.IsConditionalGlobal(name) {
			local, status := e.Symbols.Variable(function.Name, function.At.File, name)
			if status != symbols.LookupKnown || local.Count == 0 {
				return true
			}
		}
	}
	for _, child := range expressionChildren(store, node) {
		if e.hasConditionalGlobal(function, store, child) {
			return true
		}
	}
	return false
}

func (e *Engine) uncertainBuiltinBinding(store *model.ExprStore, id model.ExprID) bool {
	node, ok := store.Node(id)
	if !ok {
		return true
	}
	if node.Kind == model.ExprCall {
		if !e.Policy.FunctionKnown() {
			return true
		}
		name := e.Policy.Function(store.Symbol(node.Symbol()))
		if spec, known := contracts.BuiltinView(name); known && spec.Name == name && e.userFunctionMayBind(name) {
			function, found := e.Symbols.Function(name)
			if !found || !function.Symbol.Definite || function.Symbol.Ambiguous || function.Symbol.Duplicate || e.Symbols.IsAmbiguous(name) || !e.SourcesComplete && !e.functionNamesComplete {
				return true
			}
		}
	}
	for _, child := range expressionChildren(store, node) {
		if e.uncertainBuiltinBinding(store, child) {
			return true
		}
	}
	return false
}

func (e *Engine) resolveIntegerCall(name string, values []int) (int, bool) {
	key := e.Policy.Function(name)
	spec, ok := contracts.BuiltinView(key)
	if !ok || spec.Name != key || spec.MethodSupport != contracts.BuiltinModeled || !spec.Foldable || !contracts.BuiltinMethodSemanticsAvailable(spec, e.Config.Engine) || e.userFunctionMayBind(name) {
		return 0, false
	}
	return expr.Call(spec.Name, values)
}

func (e *Engine) userFunctionMayBind(name string) bool {
	if !e.Policy.FunctionKnown() || e.Policy.LegacyCultureAmbiguous(name) {
		return true
	}
	key := e.Policy.Function(name)
	if spec, ok := contracts.BuiltinView(key); ok && spec.Name == key && spec.Kind&contracts.BuiltinMethod != 0 && contracts.BuiltinAvailable(spec, e.Config.Engine) {
		return false
	}
	if e.Symbols == nil || !e.SourcesComplete && !e.functionNamesComplete {
		return true
	}
	function, ok := e.Symbols.Function(name)
	if !ok {
		return e.Symbols.IsAmbiguous(name)
	}
	return function.Symbol.Expression || !function.Symbol.Definite || function.Symbol.Ambiguous || function.Symbol.Duplicate || e.Symbols.IsAmbiguous(name)
}

func numericDefaultSyntax(source string) bool {
	if model.ExpressionContainsNativeInvalidNumericLiteral(source) {
		return true
	}
	cursor := model.NewExpressionTokenCursor(source)
	number := false
	for token, ok := cursor.Pop(); ok; token, ok = cursor.Pop() {
		switch token {
		case "(", ")", "+", "-", "*", "/", "%", "<", "<=", ">", ">=", "==", "!=", "&&", "||", "&", "|", "^", "!", "~":
		default:
			if _, err := strconv.ParseInt(token, 0, 64); err != nil {
				return false
			}
			number = true
		}
	}
	return number
}

func defaultReferenceMethod(name string) bool {
	switch strings.ToUpper(name) {
	case "ERDNAME", "FINDELEMENT", "FINDLASTELEMENT", "GETNUM", "STRJOIN":
		return true
	}
	return false
}

func (e *Engine) metadataReferenceBuiltin(name string) bool {
	if !e.Policy.FunctionKnown() {
		return false
	}
	key := e.Policy.Function(name)
	if e.userFunctionMayBind(name) {
		return false
	}
	spec, known := contracts.BuiltinView(key)
	return known && spec.Name == key && !e.Config.Builtins[key] &&
		spec.Kind&contracts.BuiltinMethod != 0 && spec.MethodSupport == contracts.BuiltinModeled &&
		spec.Foldable && contracts.BuiltinMethodSemanticsAvailable(spec, e.Config.Engine) &&
		(key == "ERDNAME" || key == "GETNUM")
}

type loaderMutationOutcome struct {
	status headerValidation
	fault  string
}

func (e *Engine) applyLoaderMutation(report *Report, functionName, source string, constants map[string]int, construction bool) loaderMutationOutcome {
	if e.Initial != nil {
		if e.loaderConstants == nil {
			e.loaderConstants = cloneInts(constants)
		}
		// Do not let an uncertain earlier write re-enter replay as an exact
		// value, and do not pass the shared map to Initial: the initializer
		// mutates its argument in place.
		e.invalidateLoaderFactsForFunction(functionName)
		file, hasFile := e.loaderFunctionFile(functionName)
		working := make(map[string]int, len(e.loaderConstants))
		for name, value := range e.loaderConstants {
			if !e.loaderIsUnknown(file, hasFile, name) {
				working[name] = value
			}
		}
		var updated map[string]int
		outcome := loaderMutationOutcome{status: headerValid}
		if construction {
			var value initial.ConstructionValue
			updated, value = e.Initial.ApplyLoaderConstructionMutation(functionName, source, working)
			switch value.State {
			case initial.ConstructionFault:
				if value.Fault != "" {
					outcome.status, outcome.fault = headerInvalid, value.Fault
				}
			case initial.ConstructionUnknown:
				outcome.status = headerUnknown
			}
		} else {
			var failed, uncertain bool
			updated, failed, uncertain = e.Initial.ApplyLoaderExpressionMutation(functionName, source, working)
			if failed {
				outcome.status = headerInvalid
			} else if uncertain {
				outcome.status = headerUnknown
			}
		}
		if updated == nil {
			updated = map[string]int{}
		}
		if e.Symbols != nil {
			if function, ok := e.Symbols.Function(functionName); ok {
				file := model.NormalizeLazyPath("", function.Symbol.At.File)
				known := e.loaderKnownByFile[file]
				if known == nil {
					known = map[string]bool{}
					e.loaderKnownByFile[file] = known
				}
				for name, value := range updated {
					previous, exists := e.loaderConstants[name]
					if !exists || e.loaderIsUnknown(file, true, name) || previous != value {
						known[name] = true
					}
				}
			}
		}
		e.loaderConstants = updated
		for name := range e.loaderUnknown {
			if _, overwritten := updated[name]; overwritten && !e.Loader.SourceOrderAmbiguous && !e.loaderPersistentUnknown[name] {
				delete(e.loaderUnknown, name)
			}
		}
		return outcome
	}
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, source)
	if ok {
		report.LoaderMutations = append(report.LoaderMutations, e.loaderMutations(functionName, &store, id, constants)...)
	}
	return loaderMutationOutcome{status: headerUnknown}
}

func (e *Engine) invalidateLoaderFactsForFunction(functionName string) {
	invalidator, ok := e.Initial.(interface {
		InvalidateLoaderFact(functionName, name string, global bool)
	})
	if !ok {
		return
	}
	e.forEachLoaderUnknown(functionName, func(name string) {
		invalidator.InvalidateLoaderFact(functionName, name, false)
		invalidator.InvalidateLoaderFact(functionName, name, true)
	})
}
