package analysis

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

func (a *projectAnalyzer) argumentValueType(source string, deferred bool) (bool, bool) {
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, strings.TrimSpace(source))
	if !ok || deferred && expressionTypeDependsOnScope(&store, id) {
		return false, false
	}
	return a.expressionValueType(&store, id)
}

func (a *projectAnalyzer) expressionValueType(store *model.ExprStore, id model.ExprID) (bool, bool) {
	return a.expressionNodeValueType(store, id)
}

func (a *projectAnalyzer) expressionNodeValueType(store *model.ExprStore, id model.ExprID) (bool, bool) {
	node, ok := store.Node(id)
	if !ok {
		return false, false
	}
	switch node.Kind {
	case model.ExprName:
		if _, _, valid := expr.ParseExponent(store.Symbol(node.Symbol()), a.config.Engine); valid {
			return false, true
		}
		return a.variableValueType(a.names.VariableReference(store.Symbol(node.Symbol())))
	case model.ExprArray:
		return a.variableValueType(a.names.VariableReference(store.Symbol(node.Symbol())))
	case model.ExprCall:
		return a.expressionCallValueType(store, node)
	case model.ExprInteger:
		return false, true
	case model.ExprString:
		return true, true
	case model.ExprUnary:
		stringValue, known := a.expressionNodeValueType(store, node.Left)
		return false, known && !stringValue
	case model.ExprBinary:
		return a.expressionBinaryValueType(store, node)
	case model.ExprConditional:
		return a.expressionConditionalValueType(store, node)
	default:
		return false, false
	}
}

func (a *projectAnalyzer) expressionCallValueType(store *model.ExprStore, node model.ExprNode) (bool, bool) {
	rawName := store.Symbol(node.Symbol())
	name := a.names.Function(rawName)
	if index, ok := a.functionIndex(rawName); ok && !a.resolvingLoadingExpr {
		function := a.result.Functions[index]
		if function.Expression && function.Definite && !function.Ambiguous && !function.Duplicate && !a.symbols.IsAmbiguous(name) {
			return function.StringReturn, true
		}
		if function.Expression || function.Ambiguous || function.Duplicate || a.symbols.IsAmbiguous(name) {
			return false, false
		}
	}
	if !a.resolvingLoadingExpr && a.userFunctionMayBind(name) || a.customBuiltin(name) {
		return false, false
	}
	if spec, ok := contracts.BuiltinView(name); ok && spec.Name == name && spec.Kind&contracts.BuiltinMethod != 0 &&
		spec.MethodSupport == contracts.BuiltinModeled && contracts.BuiltinMethodSemanticsAvailable(spec, a.config.Engine) {
		return spec.Return == contracts.BuiltinString, true
	}
	return false, false
}

func (a *projectAnalyzer) declarationCallValueType(source string) (bool, bool) {
	rawName := strings.TrimSpace(source)
	name := a.names.Function(rawName)
	if a.customBuiltin(name) {
		return false, false
	}
	if !a.names.FunctionKnown() && rawName != name {
		return false, false
	}
	spec, ok := contracts.BuiltinView(name)
	if !ok || spec.Name != name || spec.Kind&contracts.BuiltinMethod == 0 ||
		spec.MethodSupport != contracts.BuiltinModeled || !contracts.BuiltinMethodSemanticsAvailable(spec, a.config.Engine) {
		return false, false
	}
	return spec.Return == contracts.BuiltinString, true
}

func (a *projectAnalyzer) expressionBinaryValueType(store *model.ExprStore, node model.ExprNode) (bool, bool) {
	leftString, leftKnown := a.expressionNodeValueType(store, node.Left)
	rightString, rightKnown := a.expressionNodeValueType(store, node.Right)
	if !leftKnown || !rightKnown {
		return false, false
	}
	op := store.Symbol(node.Symbol())
	if leftString != rightString {
		return op == "*", op == "*"
	}
	if op == "+" {
		return leftString, true
	}
	if leftString {
		switch op {
		case "==", "!=", "<>", "<", "<=", ">", ">=":
			return false, true
		default:
			return false, false
		}
	}
	return false, true
}

func (a *projectAnalyzer) expressionConditionalValueType(store *model.ExprStore, node model.ExprNode) (bool, bool) {
	conditionString, conditionKnown := a.expressionNodeValueType(store, node.Left)
	trueString, trueKnown := a.expressionNodeValueType(store, node.Right)
	falseString, falseKnown := a.expressionNodeValueType(store, node.Third)
	if !conditionKnown || conditionString || !trueKnown || !falseKnown || trueString != falseString {
		return false, false
	}
	return trueString, true
}
