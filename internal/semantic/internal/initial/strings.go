package initial

import (
	"sort"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

// StringConstant reads one effective constant without materializing a merged
// global/local map for the requested scope.
func (e *Engine) StringConstant(functionName, name string) (string, bool) {
	name = e.host.Policy().Variable(name)
	if functionName != "" {
		if scope, ok := e.host.Scope(functionName); ok && scopeHas(scope, name) {
			value, known := e.facts.localStrings[scope.Key][name]
			return value, known
		}
	}
	value, known := e.facts.globalStrings[name]
	return value, known
}

func (e *Engine) refreshGlobalStrings() {
	clear(e.facts.globalStrings)
	var numericScope symbols.ScopeKey
	var numericConstants map[string]int
	numericKnown := false
	constantsFor := func(scope symbols.ScopeKey) map[string]int {
		if !numericKnown || scope != numericScope {
			numericScope = scope
			numericConstants = e.scopeConstants(scope)
			numericKnown = true
		}
		return numericConstants
	}
	declarations := make(map[string]model.DeclarationSyntax)
	for name, declaration := range e.globals {
		if declaration.Symbol.Count == 1 && declaration.Symbol.Known && declaration.Declaration.Has(model.DeclarationConst) && declaration.Declaration.Command == "#DIMS" && symbols.InitializerValueCount(declaration.Declaration) == 1 {
			declarations[name] = declaration.Declaration
		}
	}
	dependents := make(map[string][]string, len(declarations))
	for name, declaration := range declarations {
		dependencies := map[string]bool{}
		e.collectDeclaredDependencies(declaration.Initializer(0), declarations, dependencies)
		for dependency := range dependencies {
			dependents[dependency] = append(dependents[dependency], name)
		}
	}
	for _, names := range dependents {
		sort.Strings(names)
	}
	queue := make([]string, 0, len(declarations))
	for name := range declarations {
		queue = append(queue, name)
	}
	sort.Strings(queue)
	queued := make(map[string]bool, len(queue))
	for _, name := range queue {
		queued[name] = true
	}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		queued[name] = false
		value, known := e.constantStringExpressionWithConstants(declarations[name].Initializer(0), symbols.ScopeKey{}, constantsFor)
		if !known {
			continue
		}
		if previous, exists := e.facts.globalStrings[name]; exists && previous == value {
			continue
		}
		e.facts.globalStrings[name] = value
		for _, dependent := range dependents[name] {
			if !queued[dependent] {
				queue = append(queue, dependent)
				queued[dependent] = true
			}
		}
	}
	e.refreshLocalStrings()
}

func (e *Engine) refreshLocalStrings() {
	var numericScope symbols.ScopeKey
	var numericConstants map[string]int
	numericKnown := false
	constantsFor := func(scope symbols.ScopeKey) map[string]int {
		if !numericKnown || scope != numericScope {
			numericScope = scope
			numericConstants = e.scopeConstants(scope)
			numericKnown = true
		}
		return numericConstants
	}
	clear(e.facts.localStrings)
	for _, declaration := range e.locals {
		if declaration.Symbol.Character || declaration.Unknown || declaration.Declaration.Has(model.DeclarationDynamic) || declaration.Declaration.Has(model.DeclarationRef) || !declaration.Declaration.Has(model.DeclarationConst) {
			continue
		}
		if declaration.Declaration.Command != "#DIMS" || symbols.InitializerValueCount(declaration.Declaration) != 1 {
			continue
		}
		values := e.facts.localStrings[declaration.Scope]
		if values == nil {
			values = map[string]string{}
			e.facts.localStrings[declaration.Scope] = values
		}
		if value, known := e.constantStringExpressionWithConstants(declaration.Declaration.Initializer(0), declaration.Scope, constantsFor); known {
			values[declaration.Name] = value
		}
	}
}

func (e *Engine) constantStringExpression(source string, scope symbols.ScopeKey) (string, bool) {
	return e.constantStringExpressionWithConstants(source, scope, e.scopeConstants)
}

func (e *Engine) constantStringExpressionWithConstants(source string, scope symbols.ScopeKey, constantsFor func(symbols.ScopeKey) map[string]int) (string, bool) {
	source = model.TrimSyntaxSpace(source, model.DefaultSyntaxPolicy())
	if expr.HasFormattedInterpolation(source) {
		return "", false
	}
	store, id, ok := e.cachedExpression(source)
	if !ok {
		return "", false
	}
	var visit func(model.ExprID) (string, bool)
	visit = func(id model.ExprID) (string, bool) {
		node, ok := store.Node(id)
		if !ok {
			return "", false
		}
		switch node.Kind {
		case model.ExprString:
			return store.Symbol(node.Symbol()), true
		case model.ExprName:
			name := e.host.Policy().Variable(store.Symbol(node.Symbol()))
			if scope.Owner != "" {
				if local, ok := e.host.Scope(scope.Owner); ok && local.Key == scope && scopeHas(local, name) {
					value, known := e.facts.localStrings[scope][name]
					return value, known
				}
			}
			if value, known := e.facts.globalStrings[name]; known {
				return value, true
			}
			return "", false
		case model.ExprBinary:
			switch store.Symbol(node.Symbol()) {
			case "+":
				left, leftOK := visit(node.Left)
				right, rightOK := visit(node.Right)
				return left + right, leftOK && rightOK
			case "*":
				for _, pair := range [][2]model.ExprID{{node.Left, node.Right}, {node.Right, node.Left}} {
					text, known := visit(pair[0])
					if !known {
						continue
					}
					count := expr.EvaluateID(store, pair[1], constantsFor(scope), e.host.Policy().Variable, e.host.ResolveLoaderInteger)
					if !count.Known || count.Fault != "" || count.Value < 0 || count.Value >= contracts.StringRepeatLimit || count.Value != 0 && len(text) > contracts.FoldedStringLimit/count.Value {
						return "", false
					}
					return strings.Repeat(text, count.Value), true
				}
			}
			return "", false
		case model.ExprConditional:
			condition := expr.EvaluateID(store, node.Left, constantsFor(scope), e.host.Policy().Variable, e.host.ResolveLoaderInteger)
			if !condition.Known {
				return "", false
			}
			if condition.Value != 0 {
				return visit(node.Right)
			}
			return visit(node.Third)
		case model.ExprCall:
			name := e.host.Policy().Function(store.Symbol(node.Symbol()))
			args := store.ExprArgs(node)
			if len(args) == 0 {
				return "", false
			}
			if name == "TOSTR" && len(args) == 1 {
				value := expr.EvaluateID(store, args[0], constantsFor(scope), e.host.Policy().Variable, e.host.ResolveLoaderInteger)
				if !value.Known || value.Fault != "" {
					return "", false
				}
				return strconv.Itoa(value.Value), true
			}
			if !e.host.LoaderBuiltin(name) {
				return "", false
			}
			if host, ok := e.host.(interface{ LoaderStringBuiltin(string) bool }); ok && !host.LoaderStringBuiltin(name) {
				return "", false
			}
			text, known := visit(args[0])
			if !known {
				return "", false
			}
			values := make([]int, 0, len(args)-1)
			for _, argument := range args[1:] {
				value := expr.EvaluateID(store, argument, constantsFor(scope), e.host.Policy().Variable, e.host.ResolveLoaderInteger)
				if !value.Known || value.Fault != "" {
					return "", false
				}
				values = append(values, value.Value)
			}
			return foldStringMethod(name, text, values, e.host.Policy().Engine())
		}
		return "", false
	}
	return visit(id)
}

func foldStringMethod(name, text string, values []int, engine string) (string, bool) {
	if !asciiString(text) {
		return "", false
	}
	if (name == "TOUPPER" || name == "TOLOWER") && len(values) == 0 {
		if !strings.EqualFold(engine, "emuera-em") && (name == "TOUPPER" && strings.Contains(text, "i") || name == "TOLOWER" && strings.Contains(text, "I")) {
			return "", false
		}
		if name == "TOUPPER" {
			return strings.ToUpper(text), true
		}
		return strings.ToLower(text), true
	}
	if name != "SUBSTRINGU" && name != "CHARATU" || len(values) > 2 || name == "CHARATU" && len(values) != 1 {
		return "", false
	}
	if name == "CHARATU" {
		position := values[0]
		if position < 0 || position >= len(text) {
			return "", true
		}
		return text[position : position+1], true
	}
	position, length := 0, -1
	if len(values) > 0 {
		position = int(int32(values[0]))
	}
	if len(values) == 2 {
		length = int(int32(values[1]))
	}
	if position >= len(text) || length == 0 {
		return "", true
	}
	if length < 0 || length > len(text) {
		length = len(text)
	}
	position = max(position, 0)
	return text[position:min(position+length, len(text))], true
}

func asciiString(text string) bool {
	for i := range len(text) {
		if text[i] >= 0x80 {
			return false
		}
	}
	return true
}
