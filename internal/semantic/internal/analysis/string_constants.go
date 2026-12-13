package analysis

import (
	"strconv"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func resetStringConstants(destination, source map[string]string) map[string]string {
	if destination == nil {
		destination = make(map[string]string, len(source))
	} else {
		clear(destination)
	}
	for name, value := range source {
		destination[name] = value
	}
	return destination
}

func (a *projectAnalyzer) declarationStringConstant(declaration model.DeclarationSyntax) (string, bool) {
	if !declaration.Has(model.DeclarationConst) || declaration.Command != "#DIMS" ||
		symbols.InitializerValueCount(declaration) != 1 {
		return "", false
	}
	if a.initial != nil {
		return a.initial.ConstantStringExpression("", declaration.Initializer(0))
	}
	return a.constantStringExpression(declaration.Initializer(0))
}

func (a *projectAnalyzer) constantStringExpression(source string) (string, bool) {
	source = model.TrimSyntaxSpace(source, model.DefaultSyntaxPolicy())
	if expr.HasFormattedInterpolation(source) {
		return "", false
	}
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, source)
	if !ok {
		return "", false
	}
	var evaluate func(model.ExprID) (string, bool)
	evaluate = func(id model.ExprID) (string, bool) {
		node, ok := store.Node(id)
		if !ok {
			return "", false
		}
		switch node.Kind {
		case model.ExprString:
			return store.Symbol(node.Symbol()), true
		case model.ExprName:
			name := a.names.Variable(store.Symbol(node.Symbol()))
			if value, known := a.globalStringConstant(name); known {
				return value, true
			}
			value, known := a.stringConstants[name]
			return value, known
		case model.ExprBinary:
			if store.Symbol(node.Symbol()) != "+" {
				return "", false
			}
			left, leftOK := evaluate(node.Left)
			right, rightOK := evaluate(node.Right)
			return left + right, leftOK && rightOK
		case model.ExprConditional:
			conditionResult := expr.EvaluateID(&store, node.Left, a.constants, a.names.Variable, a.resolveLoaderIntegerCall)
			condition, known := conditionResult.Value, conditionResult.Known
			if !known {
				return "", false
			}
			if condition != 0 {
				return evaluate(node.Right)
			}
			return evaluate(node.Third)
		case model.ExprCall:
			name := a.names.Function(store.Symbol(node.Symbol()))
			args := store.Args(node)
			if name != "TOSTR" || len(args) != 1 {
				return "", false
			}
			result := expr.EvaluateID(&store, args[0], a.constants, a.names.Variable, a.resolveLoaderIntegerCall)
			if !result.Known {
				return "", false
			}
			return strconv.Itoa(result.Value), true
		default:
			return "", false
		}
	}
	return evaluate(id)
}

func (a *projectAnalyzer) constantStringExpressionForFunction(functionName, source string) (string, bool) {
	if a.initial != nil {
		return a.initial.ConstantStringExpression(functionName, source)
	}
	function, locals, constants, known := a.functionScope(functionName)
	if !known {
		if functionName == "" {
			return a.constantStringExpression(source)
		}
		return "", false
	}
	scoped := *a
	scoped.function, scoped.locals, scoped.constants = function, locals, constants
	scoped.stringConstants = a.stringConstantsForFunction(function)
	return scoped.constantStringExpression(source)
}

func (a *projectAnalyzer) stringConstantsForFunction(function string) map[string]string {
	if a.initial != nil {
		return a.initial.StringConstants(function)
	}
	result := resetStringConstants(nil, nil)
	key := semanticScopeKey{owner: function, path: a.selectedFunctionPath(function)}
	_, _, constants, _ := a.functionScope(function)
	for pass := 0; pass <= len(a.localDeclarations); pass++ {
		changed := false
		for _, record := range a.localDeclarations {
			if record.owner != key.owner || record.path != key.path {
				continue
			}
			name := a.names.Variable(record.name)
			scoped := *a
			scoped.function, scoped.locals, scoped.constants = function, a.symbols.ScopeIndices(key.owner, key.path), constants
			scoped.stringConstants = result
			value, ok := scoped.declarationStringConstant(record.declaration)
			if !ok || result[name] == value {
				continue
			}
			result[name] = value
			changed = true
		}
		if !changed {
			break
		}
	}
	return result
}

func (a *projectAnalyzer) refreshGlobalStringConstants() {
	if a.initial != nil {
		a.stringConstants = resetStringConstants(a.stringConstants, a.initial.StringConstants(""))
		return
	}
	a.stringConstants = resetStringConstants(a.stringConstants, nil)
}

func (a *projectAnalyzer) globalStringConstantsMap() map[string]string {
	if a.initial != nil {
		return a.initial.StringConstants("")
	}
	return nil
}

func (a *projectAnalyzer) globalStringConstant(name string) (string, bool) {
	if a.initial == nil {
		return "", false
	}
	return a.initial.StringConstant("", name)
}
