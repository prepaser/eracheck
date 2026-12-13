package analysis

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func (a *projectAnalyzer) initialCompiletimeConstants(constants map[string]int) map[string]int {
	if a.initial == nil {
		return a.compiletimeConstants(constants)
	}
	return a.initial.MetadataConstants("", constants, nil)
}

func (a *projectAnalyzer) recordLocalInitialDeclaration(name string, declaration model.DeclarationSyntax, symbol model.VariableSymbol, dimensions []int, unknown bool, at model.Location) {
	if a.initial == nil {
		return
	}
	a.initial.RecordLocal(initialLocalDeclaration(symbol, declaration, name, a.names.FunctionDefinitionOrFunction(a.function), at.File, unknown, at))
}

func (a *projectAnalyzer) metadataSystemVariable(name string) bool {
	declaration, _, ok := contracts.SystemVariableDeclaration(name)
	if !ok || declaration.String || declaration.Character {
		return false
	}
	available, known := runtimeSystemVariableAvailable(name, a.config.Engine)
	return available && known
}

func (a *projectAnalyzer) initializerKnownNonconstant(source string) bool {
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, model.TrimSyntaxSpace(source, model.DefaultSyntaxPolicy()))
	return ok && a.initializerNodeKnownNonconstant(&store, id)
}

func (a *projectAnalyzer) initializerNodeKnownNonconstant(store *model.ExprStore, id model.ExprID) bool {
	node, ok := store.Node(id)
	if !ok {
		return false
	}
	mutableName := func(name string) bool {
		name = a.names.Variable(name)
		if symbol, known := a.variable(name); known {
			return !symbol.Constant
		}
		if spec, known := contracts.SystemVariable(name); known {
			return !systemCompiletimeConstant(spec)
		}
		return false
	}
	switch node.Kind {
	case model.ExprName:
		return mutableName(store.Symbol(node.Symbol()))
	case model.ExprArray:
		if mutableName(store.Symbol(node.Symbol())) {
			return true
		}
		for _, argument := range store.Args(node) {
			if a.initializerNodeKnownNonconstant(store, argument) {
				return true
			}
		}
	case model.ExprCall:
		name := a.names.Function(store.Symbol(node.Symbol()))
		if a.metadataReferenceBuiltin(name) {
			for index, argument := range store.Args(node) {
				if index == 0 || index == 2 {
					continue
				}
				if a.initializerNodeKnownNonconstant(store, argument) {
					return true
				}
			}
			return false
		}
		spec, known := contracts.BuiltinView(name)
		if a.customBuiltin(name) || !known || spec.Name != name || spec.Kind&contracts.BuiltinMethod == 0 || !contracts.BuiltinMethodSemanticsAvailable(spec, a.config.Engine) {
			return false
		}
		if !spec.Foldable {
			return true
		}
		for _, argument := range store.Args(node) {
			if a.initializerNodeKnownNonconstant(store, argument) {
				return true
			}
		}
	case model.ExprUnary:
		return a.initializerNodeKnownNonconstant(store, node.Left)
	case model.ExprBinary:
		return a.initializerNodeKnownNonconstant(store, node.Left) || a.initializerNodeKnownNonconstant(store, node.Right)
	case model.ExprConditional:
		return a.initializerNodeKnownNonconstant(store, node.Left) || a.initializerNodeKnownNonconstant(store, node.Right) || a.initializerNodeKnownNonconstant(store, node.Third)
	}
	return false
}
