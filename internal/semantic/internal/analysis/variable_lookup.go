package analysis

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

type namedVariableStatus uint8

const (
	namedVariableAbsent namedVariableStatus = iota
	namedVariableKnown
	namedVariableUnknown
)

func (a *projectAnalyzer) lookupNamedVariable(owner, name string) (model.ValueDeclaration, namedVariableStatus) {
	name, owner = scopedVariable(name, owner)
	name = a.names.Variable(name)
	owner = a.names.Function(owner)
	if owner != "" && a.symbols.IsConditionalLocal(owner, name) {
		return model.ValueDeclaration{}, namedVariableUnknown
	}
	if symbol, ok := a.qualifiedLocal(name + "@" + owner); ok {
		if symbol.TypeKnown {
			return valueDeclaration(symbol), namedVariableKnown
		}
		return model.ValueDeclaration{}, namedVariableUnknown
	}
	if a.symbols.IsAmbiguous(owner) {
		return model.ValueDeclaration{}, namedVariableUnknown
	}
	selectedPath := a.selectedFunctionPath(owner)
	if variable, found := a.symbols.FirstVariable(owner, selectedPath, name); found {
		if !variable.TypeKnown {
			return model.ValueDeclaration{}, namedVariableUnknown
		}
		return valueDeclaration(variable), namedVariableKnown
	}
	if a.symbols.IsConditionalGlobal(name) {
		return model.ValueDeclaration{}, namedVariableUnknown
	}
	if global, ok := a.symbols.Global(name); ok {
		if global.Count != 1 || !global.Known && !global.Character {
			return model.ValueDeclaration{}, namedVariableUnknown
		}
		return model.ValueDeclaration{
			Dimensions: append([]int(nil), global.Dimensions...), String: global.String, Character: global.Character,
			Constant: global.Constant, UnknownArray: global.UnknownArray,
		}, namedVariableKnown
	}
	return model.ValueDeclaration{}, namedVariableAbsent
}

func (a *projectAnalyzer) namedDeclaration(name string) (model.ValueDeclaration, bool) {
	declaration, status := a.lookupNamedVariable(a.function, name)
	return declaration, status == namedVariableKnown
}

func scopedVariable(name, owner string) (string, string) {
	if at := strings.LastIndexByte(name, '@'); at > 0 && at+1 < len(name) {
		return name[:at], name[at+1:]
	}
	return name, owner
}

func valueDeclaration(variable model.VariableSymbol) model.ValueDeclaration {
	return model.ValueDeclaration{
		Dimensions: append([]int(nil), variable.Dimensions...), String: variable.String, Character: variable.Character,
		Ref: variable.Ref, Constant: variable.Constant, UnknownArray: variable.UnknownArray,
	}
}
