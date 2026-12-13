package analysis

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

func (a *projectAnalyzer) reducibleMethodArguments(ref model.ExpressionReference) bool {
	_, locals, constants, known := a.functionScope(ref.Owner)
	if !known {
		return false
	}
	for _, arg := range ref.Arguments {
		if model.TrimSyntaxSpace(arg.Source, model.DefaultSyntaxPolicy()) == "" {
			continue
		}
		if arg.FormattedDynamic {
			return false
		}
		store := model.NewExprStore()
		id, ok := model.ParseExpression(&store, arg.Source)
		if !ok || !a.reducibleExpression(&store, id, locals, constants) {
			return false
		}
	}
	return true
}

func (a *projectAnalyzer) reducibleExpression(store *model.ExprStore, id model.ExprID, locals map[string]int, constants map[string]int) bool {
	node, ok := store.Node(id)
	if !ok {
		return false
	}
	switch node.Kind {
	case model.ExprInteger:
		return true
	case model.ExprString:
		return !node.FormattedDynamic()
	case model.ExprName:
		name := store.Symbol(node.Symbol())
		if _, _, valid := expr.ParseExponent(name, a.config.Engine); valid {
			return true
		}
		return a.reducibleVariable(name, locals, constants)
	case model.ExprArray:
		if !a.reducibleVariable(store.Symbol(node.Symbol()), locals, constants) {
			return false
		}
		for _, child := range store.Args(node) {
			if !a.reducibleExpression(store, child, locals, constants) {
				return false
			}
		}
		return true
	case model.ExprUnary:
		return a.reducibleExpression(store, node.Left, locals, constants)
	case model.ExprBinary:
		return a.reducibleExpression(store, node.Left, locals, constants) && a.reducibleExpression(store, node.Right, locals, constants)
	case model.ExprConditional:
		return a.reducibleExpression(store, node.Left, locals, constants) && a.reducibleExpression(store, node.Right, locals, constants) && a.reducibleExpression(store, node.Third, locals, constants)
	case model.ExprCall:
		spec, known := a.builtinSpec(store.Symbol(node.Symbol()))
		if !known || spec.Kind&contracts.BuiltinMethod == 0 || spec.MethodSupport != contracts.BuiltinModeled || !spec.Foldable {
			return false
		}
		for _, child := range store.Args(node) {
			if child != 0 && !a.reducibleExpression(store, child, locals, constants) {
				return false
			}
		}
		return true
	}
	return false
}

func (a *projectAnalyzer) reducibleVariable(name string, locals map[string]int, constants map[string]int) bool {
	key := a.names.Variable(name)
	if index, ok := locals[key]; ok {
		variable := a.result.Variables[index]
		return variable.TypeKnown && variable.Constant && !variable.Ref && !variable.UnknownArray
	}
	if _, known := constants[key]; known {
		return true
	}
	global, known := a.symbols.Global(name)
	return known && global.Known && global.Count == 1 && global.Constant && !global.UnknownArray
}
