package analysis

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

func (a *projectAnalyzer) argumentValueType(source string, deferred bool) (bool, bool) {
	store := a.expressionScratch()
	defer store.Rollback(store.Mark())
	id, ok := model.ParseExpression(store, strings.TrimSpace(source))
	if !ok || deferred && expressionTypeDependsOnScope(store, id) {
		return false, false
	}
	return a.expressionValueType(store, id)
}

func (a *projectAnalyzer) expressionValueType(store expr.Reader, id model.ExprID) (bool, bool) {
	node, ok := store.Expr(id)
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
		return a.callValueType(store.Symbol(node.Symbol()))
	case model.ExprInteger:
		return false, true
	case model.ExprString:
		return true, true
	case model.ExprUnary:
		stringValue, known := a.expressionValueType(store, node.Left)
		return false, known && !stringValue
	case model.ExprBinary:
		return a.expressionBinaryValueType(store, node)
	case model.ExprConditional:
		return a.expressionConditionalValueType(store, node)
	default:
		return false, false
	}
}

func (a *projectAnalyzer) callValueType(rawName string) (bool, bool) {
	name := a.names.Function(rawName)
	if !a.functionsFinalized && !a.resolvingLoadingExpr && a.sourcesComplete && !a.functionNamesUnknown &&
		!a.runtimeFunctionOverrideDenied(rawName) && !a.names.LegacyCultureAmbiguous(rawName) && !a.symbols.IsAmbiguous(name) {
		if result, known := a.functionReturnTypes[name]; known {
			return result, true
		}
	}
	if index, ok := a.functionIndex(rawName); ok && !a.resolvingLoadingExpr {
		function := a.result.Functions[index]
		if (a.functionsFinalized || a.functionReturnTypes == nil) && function.Expression && function.Definite && !function.Ambiguous && !function.Duplicate && !a.symbols.IsAmbiguous(name) {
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

func (a *projectAnalyzer) expressionBinaryValueType(store expr.Reader, node model.ExprNode) (bool, bool) {
	leftString, leftKnown := a.expressionValueType(store, node.Left)
	rightString, rightKnown := a.expressionValueType(store, node.Right)
	if !leftKnown || !rightKnown {
		return false, false
	}
	return contracts.BinaryType(store.Symbol(node.Symbol()), leftString, rightString)
}

func (a *projectAnalyzer) expressionConditionalValueType(store expr.Reader, node model.ExprNode) (bool, bool) {
	conditionString, conditionKnown := a.expressionValueType(store, node.Left)
	trueString, trueKnown := a.expressionValueType(store, node.Right)
	falseString, falseKnown := a.expressionValueType(store, node.Third)
	if !conditionKnown || conditionString || !trueKnown || !falseKnown || trueString != falseString {
		return false, false
	}
	return trueString, true
}
