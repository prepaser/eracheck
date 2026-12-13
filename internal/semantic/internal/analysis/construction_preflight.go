package analysis

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/check"
)

func (a *projectAnalyzer) loaderConstructionNode(store *model.ExprStore, id model.ExprID) int {
	node, ok := store.Node(id)
	if !ok {
		return check.ConstructionUncertain
	}
	switch node.Kind {
	case model.ExprArray:
		declaration, known := a.loaderConstructionVariable(store.Symbol(node.Symbol()))
		if !known || declaration.UnknownArray {
			return check.ConstructionValid
		}
		return check.ConstructionSelector(declaration, store.ExprArgs(node), a.loader.Runtime.SystemNoTarget)
	case model.ExprUnary:
		switch store.Symbol(node.Symbol()) {
		case "++", "--", "++post", "--post":
			target, exists := store.Node(node.Left)
			if !exists || target.Kind != model.ExprName && target.Kind != model.ExprArray {
				return check.ConstructionValid
			}
			declaration, known := a.loaderConstructionVariable(store.Symbol(target.Symbol()))
			if known && declaration.Constant {
				return check.ConstructionConstWrite
			}
		}
	case model.ExprCall:
		raw := store.Symbol(node.Symbol())
		name := a.names.Function(raw)
		if a.names.LegacyCultureAmbiguous(raw) || a.names.Runtime().CommonFold && model.CommonFoldAmbiguous(raw) || a.customBuiltin(name) {
			return check.ConstructionUncertain
		}
		if spec, ok := contracts.BuiltinView(name); ok {
			if spec.Name == name && spec.Kind&contracts.BuiltinMethod != 0 && spec.MethodSupport == contracts.BuiltinModeled && contracts.BuiltinMethodSemanticsAvailable(spec, a.config.Engine) {
				return check.ConstructionValid
			}
			return check.ConstructionUncertain
		}
		if !a.names.FunctionKnown() || !a.loaderNamesComplete() || !strings.EqualFold(strings.TrimSpace(a.config.World), "closed") {
			return check.ConstructionUncertain
		}
		return check.ConstructionMissingMethod
	}
	return check.ConstructionValid
}

func (a *projectAnalyzer) loaderConstructionVariable(raw string) (model.ValueDeclaration, bool) {
	if !a.names.VariableKnown() || a.names.LegacyCultureAmbiguous(raw) ||
		a.names.Runtime().CommonFold && model.CommonFoldAmbiguous(raw) {
		return model.ValueDeclaration{}, false
	}
	name := a.names.Variable(raw)
	if a.symbols.IsConditionalGlobal(name) {
		return model.ValueDeclaration{}, false
	}
	if global, ok := a.symbols.Global(name); ok {
		return model.ValueDeclaration{Dimensions: global.Dimensions, Character: global.Character, Constant: global.Constant, UnknownArray: global.UnknownArray}, (global.Known || global.Character) && global.Count == 1
	}
	available, known := runtimeSystemVariableAvailable(name, a.config.Engine)
	if !known || !available {
		return model.ValueDeclaration{}, false
	}
	declaration, _, ok := contracts.SystemVariableDeclaration(name)
	return declaration, ok
}
