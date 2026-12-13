package analysis

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

func (a *projectAnalyzer) integer(source string) (int, bool) {
	fallback := map[string]int{a.names.Variable("__INT_MAX__"): expr.MaxInteger(), a.names.Variable("__INT_MIN__"): expr.MinInteger()}
	return expr.EvaluateWithFallback(model.TrimSyntaxSpace(source, model.DefaultSyntaxPolicy()), a.constants, fallback, a.names.Variable, a.resolveIntegerCall)
}

func (a *projectAnalyzer) readerInteger(reader expr.Reader, id model.ExprID, constants map[string]int) (int, bool) {
	result := expr.EvaluateID(reader, id, constants, a.names.Variable, a.resolveIntegerCall)
	return result.Value, result.Known
}

func (a *projectAnalyzer) builtinSpec(name string) (contracts.BuiltinSpec, bool) {
	if !a.names.FunctionKnown() || !a.resolvingLoadingExpr && a.userFunctionMayBind(name) || a.customBuiltin(name) {
		return contracts.BuiltinSpec{}, false
	}
	key := a.names.Function(name)
	spec, ok := contracts.BuiltinView(key)
	if !ok || spec.Name != key || !contracts.BuiltinSemanticsAvailable(spec, a.config.Engine) {
		return contracts.BuiltinSpec{}, false
	}
	return spec, true
}

func (a *projectAnalyzer) resolveIntegerCall(name string, values []int) (int, bool) {
	spec, ok := a.builtinSpec(name)
	if !ok || spec.Kind&contracts.BuiltinMethod == 0 || spec.MethodSupport != contracts.BuiltinModeled || !spec.Foldable {
		return 0, false
	}
	return expr.Call(spec.Name, values)
}

func (a *projectAnalyzer) resolveLoaderIntegerCall(name string, values []int) (int, bool) {
	spec, ok := a.loaderBuiltinSpec(name)
	if !ok {
		return 0, false
	}
	return expr.Call(spec.Name, values)
}

func (a *projectAnalyzer) loaderBuiltinSpec(name string) (contracts.BuiltinSpec, bool) {
	if !a.names.FunctionKnown() || a.customBuiltin(name) {
		return contracts.BuiltinSpec{}, false
	}
	key := a.names.Function(name)
	spec, ok := contracts.BuiltinView(key)
	if !ok || spec.Name != key || spec.Kind&contracts.BuiltinMethod == 0 ||
		spec.MethodSupport != contracts.BuiltinModeled || !spec.Foldable ||
		!contracts.BuiltinMethodSemanticsAvailable(spec, a.config.Engine) {
		return contracts.BuiltinSpec{}, false
	}
	return spec, true
}

func (a *projectAnalyzer) userFunctionMayBind(name string) bool {
	if !a.names.FunctionKnown() {
		return true
	}
	if a.names.LegacyCultureAmbiguous(name) {
		return true
	}
	namesComplete := a.sourcesComplete
	if a.expressionMethods != nil {
		namesComplete = !a.functionNamesUnknown && a.loaderNamesComplete()
		if !namesComplete && !a.runtimeFunctionOverrideDenied(name) {
			return true
		}
	}
	if a.symbols != nil && a.symbols.IsAmbiguous(name) {
		return true
	}
	_, declared := a.functionNames[a.names.Function(name)]
	if !declared {
		return false
	}
	if !namesComplete || a.symbols == nil || a.symbols.IsAmbiguous(name) {
		return true
	}
	if !a.functionsFinalized {
		return a.expressionMethods == nil || a.expressionMethods[a.names.Function(name)]
	}
	function, ok := a.symbols.Function(name)
	return !ok || function.Symbol.Expression || !function.Symbol.Definite || function.Symbol.Ambiguous || function.Symbol.Duplicate
}
