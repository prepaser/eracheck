package defaults

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func (e *Engine) bindParameters(report *Report, function model.FunctionSymbol, scope Scope) model.FunctionSymbol {
	if e.Symbols == nil || !e.Policy.VariableKnown() {
		return function
	}
	for index := range function.Header.Parameters {
		parameter := function.Header.Parameters[index]
		declaration, private, state := e.binding(scope, parameter)
		if state == LookupUnknown {
			continue
		}
		if state == LookupAbsent {
			if parameter.Name != "" && parameter.Assignable && !e.unknownParameter(scope, parameter) {
				report.Candidates = append(report.Candidates, diagnostic(function.At, "ERA176", fmt.Sprintf("function argument %d references an undeclared variable %q", index+1, parameter.Name)))
			}
			continue
		}
		parameter.Dimensions = append([]int(nil), declaration.Dimensions...)
		parameter.String, parameter.Character, parameter.TypeKnown = declaration.String, declaration.Character, true
		parameter.UnknownArray = declaration.UnknownArray
		parameter.Private = parameter.Private || private
		parameter.BindingUnknown = false
		parameter.Constant = parameter.Constant || declaration.Constant
		report.BindingUpdates = append(report.BindingUpdates, BindingUpdate{Function: function.Name, Parameter: index, Value: parameter})
		function.Header.Parameters[index] = parameter
	}
	return function
}

func (e *Engine) binding(scope Scope, parameter model.FunctionParameter) (model.ValueDeclaration, bool, LookupStatus) {
	base, remote, qualified := symbols.SplitQualifiedLocal(parameter.Name)
	name := e.Policy.Variable(parameter.Name)
	owner := scope.Owner
	if qualified {
		name = e.Policy.Variable(base)
		if e.Symbols.IsConditionalLocal(scope.Owner, name) || e.Symbols.IsConditionalGlobal(name) {
			return model.ValueDeclaration{}, false, LookupUnknown
		}
		if variable, status := e.Symbols.Variable(scope.Owner, scope.Path, name); status == symbols.LookupUnknown {
			return model.ValueDeclaration{}, false, LookupUnknown
		} else if status == symbols.LookupKnown && variable.Private && variable.Count > 0 {
			return model.ValueDeclaration{}, false, LookupAbsent
		}
		owner = e.Policy.Function(remote)
		if !e.qualifiedOwnerKnown(owner) && !qualifiedSystemLocal(name) {
			return model.ValueDeclaration{}, false, LookupAbsent
		}
	} else if variable, status := e.Symbols.Variable(owner, scope.Path, name); status != symbols.LookupAbsent {
		if status == symbols.LookupUnknown {
			return model.ValueDeclaration{}, false, LookupUnknown
		}
		if variable.Private && variable.Count > 0 {
			if !variable.TypeKnown {
				return model.ValueDeclaration{}, false, LookupUnknown
			}
			return valueDeclaration(variable), true, LookupKnown
		}
		// Count-zero header placeholders are resolved against globals/system storage.
	}
	if global, ok := e.Symbols.Global(name); ok {
		if qualified {
			return model.ValueDeclaration{}, false, LookupAbsent
		}
		if global.Count != 1 || !global.Known && !global.Character {
			return model.ValueDeclaration{}, false, LookupUnknown
		}
		return valueDeclaration(global), false, LookupKnown
	}
	if declaration, storage, ok := contracts.SystemVariableDeclaration(name); ok {
		spec, specOK := contracts.SystemVariable(name)
		if !specOK || !systemVariableAvailable(spec, e.Config.Engine) {
			return model.ValueDeclaration{}, false, LookupAbsent
		}
		if qualified && storage != contracts.VariableLocal {
			return model.ValueDeclaration{}, false, LookupAbsent
		}
		declaration.Constant = spec.Constant
		declaration.UnknownArray = len(declaration.Dimensions) > 0
		if bounds, known := e.Loader.VariableSizeFacts.Bounds[name]; known && len(bounds) == len(declaration.Dimensions) {
			declaration.Dimensions = append([]int(nil), bounds...)
			declaration.UnknownArray = false
		}
		return declaration, false, LookupKnown
	}
	return model.ValueDeclaration{}, false, LookupAbsent
}

func (e *Engine) qualifiedOwnerKnown(owner string) bool {
	if e.Symbols == nil {
		return false
	}
	_, ok := e.Symbols.Function(owner)
	return ok
}

func qualifiedSystemLocal(name string) bool {
	declaration, storage, known := contracts.SystemVariableDeclaration(name)
	return known && storage == contracts.VariableLocal && len(declaration.Dimensions) > 0
}

func systemVariableAvailable(spec contracts.SystemVariableSpec, engine string) bool {
	switch strings.ToUpper(strings.TrimSpace(engine)) {
	case "EMUERA-EM":
		return spec.EmueraEM
	case "EMUERA-1824":
		return spec.Emuera1824
	default:
		return spec.EmueraEM && spec.Emuera1824
	}
}

func (e *Engine) unknownParameter(scope Scope, parameter model.FunctionParameter) bool {
	// Conditional bindings are represented by an absent scope entry. Returning
	// true here keeps open-world conditional declarations conservative.
	if e.Symbols == nil {
		return true
	}
	if e.Symbols.IsConditionalLocal(scope.Owner, parameter.Name) || e.Symbols.IsConditionalGlobal(parameter.Name) {
		return true
	}
	_, status := e.Symbols.Variable(scope.Owner, scope.Path, parameter.Name)
	return status == symbols.LookupUnknown
}
