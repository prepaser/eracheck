package analysis

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/initial"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
	"strings"
)

type initialHost struct{ analyzer *projectAnalyzer }

func (h initialHost) Policy() symbols.Policy {
	return symbols.NewPolicy(h.analyzer.loader.Runtime)
}

func (h initialHost) Scope(functionName string) (initial.ScopeView, bool) {
	owner, _, locals, known := h.analyzer.functionScopeLocals(functionName)
	if !known {
		return initial.ScopeView{}, false
	}
	key := symbols.ScopeKey{Owner: h.Policy().Function(owner), Path: h.analyzer.selectedFunctionPath(owner)}
	return initial.ScopeView{
		Key: key,
		RangeNames: func(visit func(string) bool) {
			for name := range locals {
				if !visit(name) {
					return
				}
			}
		},
		Variable: func(name string) (model.VariableSymbol, bool) {
			index, ok := locals[h.Policy().Variable(name)]
			if !ok || index < 0 || index >= len(h.analyzer.result.Variables) {
				return model.VariableSymbol{}, false
			}
			return h.analyzer.result.Variables[index], true
		},
	}, true
}

func (h initialHost) Global(name string) (model.GlobalSymbol, bool) {
	name = h.Policy().Variable(name)
	global, ok := h.analyzer.symbols.Global(name)
	if !ok {
		return model.GlobalSymbol{}, false
	}
	return global, true
}

func (h initialHost) ResolveLoaderInteger(name string, values []int) (int, bool) {
	return h.analyzer.resolveLoaderIntegerCall(name, values)
}

func (h initialHost) LoaderBuiltin(name string) bool {
	spec, ok := h.analyzer.loaderBuiltinSpec(name)
	return ok && spec.Foldable
}

func (h initialHost) LoaderStringBuiltin(name string) bool {
	return h.LoaderBuiltin(name) && !h.analyzer.userFunctionMayBind(name)
}

func (h initialHost) BuiltinResolved(name string) bool {
	a := h.analyzer
	if !a.names.FunctionKnown() || a.customBuiltin(name) {
		return false
	}
	key := a.names.Function(name)
	spec, ok := contracts.BuiltinView(key)
	return ok && spec.Name == key && spec.Kind&contracts.BuiltinMethod != 0 && spec.MethodSupport == contracts.BuiltinModeled && contracts.BuiltinMethodSemanticsAvailable(spec, a.config.Engine)
}

func (h initialHost) NamedVariableCertain(owner, name string) bool {
	a := h.analyzer
	policy := h.Policy()
	if !a.loaderNamesComplete() || !policy.VariableKnown() || policy.LegacyCultureAmbiguous(name) || policy.Runtime().CommonFold && model.CommonFoldAmbiguous(name) {
		return false
	}
	if a.symbols.IsConditionalLocal(owner, name) {
		return false
	}
	if scope, ok := h.Scope(owner); ok {
		if variable, exists := scope.Variable(name); exists {
			return variable.Count == 1 && variable.TypeKnown && !variable.UnknownArray
		}
	}
	return !a.symbols.IsConditionalGlobal(name)
}

func (h initialHost) MetadataBuiltin(name string) bool {
	return h.analyzer.metadataReferenceBuiltin(name)
}

func (h initialHost) MetadataSystemVariable(name string) bool {
	return h.analyzer.metadataSystemVariable(name)
}

func (h initialHost) LoaderPBAND() (int, bool) {
	runtime := h.analyzer.loader.Runtime
	return runtime.DefaultPBAND, runtime.Loaded && runtime.DefaultPBANDKnown
}

func (h initialHost) ReferenceVariable(functionName, methodName string, reader expr.Reader, id model.ExprID) bool {
	store, ok := reader.(*model.ExprStore)
	if !ok {
		return false
	}
	return h.analyzer.defaultReferenceVariable(functionName, methodName, store, id)
}

func (h initialHost) ResolveLoaderSelector(functionName, array string, dimension int, key string, bare bool) (int, initial.SelectorResolution) {
	a := h.analyzer
	if bare {
		if !a.loaderNamesComplete() || !a.names.VariableKnown() || a.names.LegacyCultureAmbiguous(key) || a.names.Runtime().CommonFold && model.CommonFoldAmbiguous(key) {
			return 0, initial.SelectorUnknown
		}
		if functionName != "" {
			scope, available := h.Scope(functionName)
			if !available {
				return 0, initial.SelectorUnknown
			}
			if variable, exists := scope.Variable(a.names.Variable(key)); exists && variable.Count > 0 {
				if !variable.TypeKnown {
					return 0, initial.SelectorUnknown
				}
				return 0, initial.SelectorBinding
			}
		}
		_, status := a.lookupNamedVariable(functionName, key)
		switch status {
		case namedVariableKnown:
			return 0, initial.SelectorBinding
		case namedVariableUnknown:
			return 0, initial.SelectorUnknown
		}
		if _, ok := contracts.SystemVariable(a.names.Variable(key)); ok {
			return 0, initial.SelectorBinding
		}
		if _, ok := a.symbols.Function(key); ok {
			return 0, initial.SelectorUnknown
		}
	}
	array = a.names.Variable(array)
	declaration, known := a.formalStringIndexDeclaration(functionName, array)
	if !known {
		if _, _, system := contracts.SystemVariableDeclaration(array); !system {
			return 0, initial.SelectorUnknown
		}
	}
	if known && (declaration.UnknownArray || !strings.EqualFold(a.config.Engine, "emuera-em")) {
		return 0, initial.SelectorUnknown
	}
	if known && (a.loader.UserTableSourcesUnknown || a.userTableBinder != nil && (a.userTableBinder.incomplete || a.userTableBinder.unresolved[array] != 0)) {
		return 0, initial.SelectorUnknown
	}
	first, last := dimension, dimension
	if dimension < 0 {
		first, last = 0, 3
	}
	for i := first; i <= last; i++ {
		if target, allowed := contracts.CSVStringIndexTarget(array, i, declaration.Character, known); allowed {
			if table, exists := a.loader.CSVNameTables.TableWithSuffix(target, 0, false); exists && (table.Ambiguous || table.SourceAmbiguous) {
				return 0, initial.SelectorUnknown
			}
		}
		if known && i >= 0 && (!declaration.Character || i > 0) {
			axis := i + 1
			if declaration.Character {
				axis = i
			}
			explicit := len(declaration.Dimensions) > 1
			if table, exists := a.loader.ERDNameTables.TableWithSuffix(array, axis, explicit); exists && (table.Ambiguous || table.SourceAmbiguous) {
				return 0, initial.SelectorUnknown
			}
		}
		if index, found := contracts.ResolveStringIndexValueWithDeclaration(a.loader.CSVNameTables, a.loader.ERDNameTables, array, i, key, declaration, known, a.loader.Aliases); found {
			return index, initial.SelectorKey
		}
	}
	return 0, initial.SelectorMissing
}

func initialGlobalDeclaration(symbol model.GlobalSymbol, declaration model.DeclarationSyntax, name string, at model.Location) initial.GlobalDeclaration {
	if symbol.Count == 0 {
		symbol.Count = 1
	}
	return initial.GlobalDeclaration{Name: name, Declaration: declaration, Symbol: symbol, At: at}
}

func initialLocalDeclaration(symbol model.VariableSymbol, declaration model.DeclarationSyntax, name string, owner, path string, unknown bool, at model.Location) initial.LocalDeclaration {
	return initial.LocalDeclaration{
		Scope: symbols.ScopeKey{Owner: owner, Path: model.NormalizeLazyPath("", path)},
		Name:  name, Declaration: declaration, Symbol: symbol, Unknown: unknown, At: at,
	}
}
