package analysis

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/defaults"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

type defaultsLookup struct {
	analyzer  *projectAnalyzer
	policy    symbols.Policy
	constants map[string]int
	owner     string
}

func (h defaultsLookup) Argument(scope, source string) model.Argument {
	return h.analyzer.argumentInFunction(source, scope)
}

func (h defaultsLookup) Integer(scope, source string) (int, bool) {
	return expr.Evaluate(source, h.constants, h.policy.Variable, h.analyzer.resolveLoaderIntegerCall)
}

func (h defaultsLookup) ConstantString(scope, source string) (string, bool) {
	return h.analyzer.constantStringExpressionForFunction(scope, source)
}

func (h defaultsLookup) Variable(scope, name string) (model.ValueDeclaration, defaults.LookupStatus) {
	name = h.policy.Variable(name)
	owner := h.policy.Function(scope)
	path := ""
	if view, ok := h.analyzer.symbols.FunctionIndex(owner); ok && view >= 0 && view < len(h.analyzer.result.Functions) {
		path = model.NormalizeLazyPath("", h.analyzer.result.Functions[view].At.File)
	}
	if index, ok := h.analyzer.symbols.ScopeIndices(owner, path)[name]; ok && index >= 0 && index < len(h.analyzer.result.Variables) {
		variable := h.analyzer.result.Variables[index]
		return model.ValueDeclaration{Dimensions: variable.Dimensions, String: variable.String, Character: variable.Character, Ref: variable.Ref, Constant: variable.Constant, UnknownArray: variable.UnknownArray}, defaults.LookupKnown
	}
	if global, ok := h.analyzer.symbols.Global(name); ok {
		if global.Count != 1 || !global.Known && !global.Character {
			return model.ValueDeclaration{}, defaults.LookupUnknown
		}
		return model.ValueDeclaration{Dimensions: global.Dimensions, String: global.String, Character: global.Character, Constant: global.Constant, UnknownArray: global.UnknownArray}, defaults.LookupKnown
	}
	if declaration, storage, ok := contracts.SystemVariableDeclaration(name); ok && storage != contracts.VariableCharacter && storage != contracts.VariableEngine {
		return declaration, defaults.LookupKnown
	}
	if h.analyzer.symbols.IsConditionalLocal(owner, name) || h.analyzer.symbols.IsConditionalGlobal(name) {
		return model.ValueDeclaration{}, defaults.LookupUnknown
	}
	return model.ValueDeclaration{}, defaults.LookupAbsent
}

func (h defaultsLookup) Function(name string) (model.FunctionSymbol, bool) {
	index, ok := h.analyzer.symbols.FunctionIndex(name)
	if !ok || index < 0 || index >= len(h.analyzer.result.Functions) {
		return model.FunctionSymbol{}, false
	}
	return h.analyzer.result.Functions[index], true
}

func (a *projectAnalyzer) defaultsEngine() *defaults.Engine {
	policy := a.names
	index := a.symbols
	facts := defaults.Facts{GlobalConstants: a.globalConstants, GlobalStringConstants: map[string]string{}, Scopes: map[symbols.ScopeKey]defaults.ScopeFacts{}}
	if a.initial != nil {
		facts.GlobalStringConstants = a.initial.StringConstants("")
	}
	needed := make(map[symbols.ScopeKey]bool)
	for _, function := range a.result.Functions {
		if len(function.Header.Subnames) == 0 && len(function.Header.Parameters) == 0 {
			continue
		}
		needed[symbols.ScopeKey{
			Owner: policy.FunctionDefinitionOrFunction(function.Name), Path: model.NormalizeLazyPath("", function.At.File),
		}] = true
	}
	for _, scope := range a.symbols.ScopeKeys() {
		if !needed[scope] {
			continue
		}
		key := semanticScopeKey{owner: scope.Owner, path: scope.Path}
		constants := a.globalConstants
		copied := false
		for name, index := range a.symbols.ScopeIndices(key.owner, key.path) {
			if index >= 0 && index < len(a.result.Variables) {
				variable := a.result.Variables[index]
				previous, exists := constants[name]
				if variable.Constant && variable.ConstKnown {
					if exists && previous == variable.ConstValue {
						continue
					}
					if !copied {
						constants = cloneIntegerMap(a.globalConstants)
						copied = true
					}
					constants[name] = variable.ConstValue
				} else if exists {
					if !copied {
						constants = cloneIntegerMap(a.globalConstants)
						copied = true
					}
					delete(constants, name)
				}
			}
		}
		if !copied {
			continue
		}
		scopeKey := symbols.ScopeKey{Owner: key.owner, Path: key.path}
		scopeFacts := defaults.ScopeFacts{Constants: constants}
		facts.Scopes[scopeKey] = scopeFacts
	}
	lookup := func(scope defaults.Scope, constants map[string]int, loaderMode bool) defaults.LookupHost {
		return defaultsLookup{analyzer: a, policy: policy, constants: constants, owner: scope.Owner}
	}
	engine := defaults.New(a.config, a.loader, policy, index, facts, lookup, a.result.Functions, a.sourcesComplete)
	engine.SetUncertainSourceHeaders(a.uncertainLoaderHeaders)
	engine.SetUncertainSourceOpaque(a.uncertainLoaderOpaque)
	engine.SetFunctionNamesComplete(a.loaderNamesComplete())
	if a.initial != nil {
		engine.SetInitial(a.initial)
	}
	return engine
}

func (a *projectAnalyzer) bindDefaults() {
	report := a.defaultsEngine().Bind()
	a.result.Candidates = append(a.result.Candidates, report.Candidates...)
	for _, update := range report.BindingUpdates {
		a.symbols.SetParameter(update.FunctionIndex, update.Parameter, update.Value)
	}
	a.syncSymbolResult()
}

func (a *projectAnalyzer) runDefaults() {
	engine := a.defaultsEngine()
	full := engine.Analyze().Candidates
	light := engine.Light().Candidates
	a.result.Candidates = append(a.result.Candidates, full...)
	a.result.Candidates = append(a.result.Candidates, light...)
}

func (a *projectAnalyzer) metadataReferenceBuiltin(name string) bool {
	spec, known := a.loaderBuiltinSpec(name)
	if !known || a.customBuiltin(spec.Name) {
		return false
	}
	return spec.Name == "ERDNAME" || spec.Name == "GETNUM"
}

func (a *projectAnalyzer) formalStringIndexDeclaration(functionName, name string) (model.ValueDeclaration, bool) {
	name = a.names.Variable(name)
	owner := a.names.FunctionDefinitionOrFunction(functionName)
	path := a.selectedFunctionPath(owner)
	if indices := a.symbols.ScopeIndices(owner, path); indices != nil {
		if index, exists := indices[name]; exists && index >= 0 && index < len(a.result.Variables) {
			variable := a.result.Variables[index]
			if variable.Count > 0 {
				return model.ValueDeclaration{Dimensions: variable.Dimensions, String: variable.String, Character: variable.Character, Ref: variable.Ref, Constant: variable.Constant, UnknownArray: variable.UnknownArray}, true
			}
		}
	}
	if global, ok := a.symbols.Global(name); ok {
		return model.ValueDeclaration{Dimensions: global.Dimensions, String: global.String, Character: global.Character, Constant: global.Constant, UnknownArray: global.UnknownArray || !global.Known}, true
	}
	return model.ValueDeclaration{}, false
}

func (a *projectAnalyzer) defaultReferenceVariable(functionName, methodName string, store *model.ExprStore, id model.ExprID) bool {
	node, ok := store.Node(id)
	if !ok || node.Kind != model.ExprName {
		return false
	}
	declaration, known := a.formalStringIndexDeclaration(functionName, store.Symbol(node.Symbol()))
	if !known || declaration.UnknownArray || len(declaration.Dimensions) == 0 || !declaration.Constant {
		return false
	}
	switch methodName {
	case "ERDNAME", "GETNUM", "FINDELEMENT", "FINDLASTELEMENT", "STRJOIN":
		return true
	}
	return false
}
