package analysis

import (
	"github.com/prepaser/eracheck/internal/model"
)

func (a *projectAnalyzer) argumentDeclaration(argument model.Argument) (model.ValueDeclaration, bool) {
	if a.unknownConditionalVariable(argument.Actual.Name) {
		return model.ValueDeclaration{}, false
	}
	if argument.Local {
		return argument.Declaration, true
	}
	if global, ok := a.symbols.Global(argument.Actual.Name); ok {
		if global.Count == 1 && (global.Known || global.Character) {
			return model.ValueDeclaration{
				Dimensions: global.Dimensions, String: global.String, Constant: global.Constant,
				Character: global.Character, UnknownArray: global.UnknownArray,
			}, true
		}
	}
	return model.ValueDeclaration{}, false
}
