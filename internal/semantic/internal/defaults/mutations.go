package defaults

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/literal"
)

func (e *Engine) loaderMutations(functionName string, store *model.ExprStore, id model.ExprID, constants map[string]int) []LoaderMutation {
	scope := e.scope(functionName, "")
	mutable := cloneInts(constants)
	var out []LoaderMutation
	var visit func(model.ExprID)
	visit = func(current model.ExprID) {
		node, ok := store.Node(current)
		if !ok {
			return
		}
		switch node.Kind {
		case model.ExprUnary:
			op := store.Symbol(node.Symbol())
			if op == "++" || op == "--" || op == "++post" || op == "--post" {
				if mutation, ok := e.targetMutation(scope, store, node.Left, strings.HasPrefix(op, "++"), mutable); ok {
					out = append(out, mutation)
				}
			}
			visit(node.Left)
		case model.ExprBinary:
			op := store.Symbol(node.Symbol())
			if op == "/" || op == "%" {
				visit(node.Right)
				right := expr.EvaluateID(store, node.Right, mutable, e.Policy.Variable, e.resolveIntegerCall)
				if right.Known && right.Value == 0 {
					return
				}
				if !right.Known {
					out = append(out, LoaderMutation{Scope: scope, Invalidate: true})
					return
				}
				visit(node.Left)
				return
			}
			visit(node.Left)
			if contracts.BinaryFor(op).Lazy {
				left := expr.EvaluateID(store, node.Left, mutable, e.Policy.Variable, e.resolveIntegerCall)
				if _, short := contracts.ShortCircuit(op, left.Value, left.Known); short {
					return
				}
				if !left.Known {
					out = append(out, LoaderMutation{Scope: scope, Invalidate: true})
					return
				}
			}
			visit(node.Right)
		case model.ExprConditional:
			visit(node.Left)
			condition := expr.EvaluateID(store, node.Left, mutable, e.Policy.Variable, e.resolveIntegerCall)
			if !condition.Known {
				out = append(out, LoaderMutation{Scope: scope, Invalidate: true})
				return
			}
			if condition.Value != 0 {
				visit(node.Right)
			} else {
				visit(node.Third)
			}
		case model.ExprCall:
			name := e.Policy.Function(store.Symbol(node.Symbol()))
			args := store.Args(node)
			if name == "SETVAR" || name == "VARSETEX" {
				if mutation, ok := e.namedCallMutation(scope, store, args); ok {
					out = append(out, mutation)
				}
			}
			patternIndex, hasPattern := loaderRegexPatternIndex(name, args)
			for _, index := range loaderArgumentOrder(name, len(args)) {
				if loaderReferenceSelectorIgnored(store, node, name, index, args, e) {
					continue
				}
				visit(args[index])
				if hasPattern && index == patternIndex && loaderCallHasEagerLiteralFault(store, args, name, e) {
					break
				}
			}
		case model.ExprArray:
			for _, child := range store.Args(node) {
				visit(child)
			}
		}
	}
	visit(id)
	return out
}

func loaderRegexPatternIndex(name string, args []model.ExprID) (int, bool) {
	if len(args) < 2 {
		return 0, false
	}
	return 1, name == "REGEXPMATCH" || name == "REPLACE"
}

func loaderCallHasEagerLiteralFault(store *model.ExprStore, args []model.ExprID, name string, e *Engine) bool {
	if len(args) < 2 {
		return false
	}
	pattern, ok := store.Node(args[1])
	if !ok || pattern.Kind != model.ExprString || pattern.FormattedDynamic() {
		return false
	}
	if name == "REPLACE" && len(args) == 4 {
		mode := expr.EvaluateID(store, args[3], e.Facts.GlobalConstants, e.Policy.Variable, e.resolveIntegerCall)
		if !mode.Known || mode.Fault != "" || int32(mode.Value) == 2 {
			return false
		}
	}
	return literal.RegexInvalid(store.Symbol(pattern.Symbol()))
}

func loaderReferenceSelectorIgnored(store *model.ExprStore, node model.ExprNode, name string, index int, args []model.ExprID, e *Engine) bool {
	child, ok := store.Node(args[index])
	if !ok || child.Kind != model.ExprArray {
		return false
	}
	if name == "REGEXPMATCH" && len(args) == 4 && index == 3 {
		return true
	}
	if name == "XML_GET" || name == "XML_GET_BYNAME" {
		return index == 2
	}
	if name == "REPLACE" && len(args) == 4 && index == 2 {
		mode := expr.EvaluateID(store, args[3], e.Facts.GlobalConstants, e.Policy.Variable, e.resolveIntegerCall)
		return mode.Known && mode.Fault == "" && int32(mode.Value) == 1
	}
	return false
}

func (e *Engine) namedCallMutation(scope Scope, store *model.ExprStore, args []model.ExprID) (LoaderMutation, bool) {
	if len(args) == 0 {
		return LoaderMutation{Scope: scope, Invalidate: true}, true
	}
	node, ok := store.Node(args[0])
	if !ok || node.Kind != model.ExprString {
		return LoaderMutation{Scope: scope, Invalidate: true}, true
	}
	target := strings.TrimSpace(store.Symbol(node.Symbol()))
	if target == "" {
		return LoaderMutation{Scope: scope, Invalidate: true}, true
	}
	targetStore := model.NewExprStore()
	targetID, parsed := model.ParseExpression(&targetStore, target)
	if !parsed {
		return LoaderMutation{Scope: scope, Invalidate: true}, true
	}
	targetNode, ok := targetStore.Node(targetID)
	if !ok || targetNode.Kind != model.ExprName && targetNode.Kind != model.ExprArray {
		return LoaderMutation{Scope: scope, Invalidate: true}, true
	}
	name := e.Policy.Variable(targetStore.Symbol(targetNode.Symbol()))
	if targetNode.Kind == model.ExprArray {
		indices := targetStore.Args(targetNode)
		if len(indices) != 1 {
			return LoaderMutation{Scope: scope, Name: name, Invalidate: true}, true
		}
		index := expr.EvaluateID(&targetStore, indices[0], nil, e.Policy.Variable, e.resolveIntegerCall)
		if !index.Known || index.Value < 0 {
			return LoaderMutation{Scope: scope, Name: name, Invalidate: true}, true
		}
		value := index.Value
		return LoaderMutation{Scope: scope, Name: name, Index: &value, Invalidate: true}, true
	}
	return LoaderMutation{Scope: scope, Name: name, Invalidate: true}, true
}

func (e *Engine) targetMutation(scope Scope, store *model.ExprStore, id model.ExprID, increment bool, constants map[string]int) (LoaderMutation, bool) {
	node, ok := store.Node(id)
	if !ok || node.Kind != model.ExprName && node.Kind != model.ExprArray {
		return LoaderMutation{}, false
	}
	name := e.Policy.Variable(store.Symbol(node.Symbol()))
	delta := -1
	if increment {
		delta = 1
	}
	if node.Kind == model.ExprName {
		return LoaderMutation{Scope: scope, Name: name, Delta: delta}, true
	}
	args := store.Args(node)
	if len(args) != 1 {
		return LoaderMutation{Scope: scope, Name: name, Invalidate: true}, true
	}
	index := expr.EvaluateID(store, args[0], constants, e.Policy.Variable, e.resolveIntegerCall)
	if !index.Known || index.Value < 0 {
		return LoaderMutation{Scope: scope, Name: name, Invalidate: true}, true
	}
	value := index.Value
	return LoaderMutation{Scope: scope, Name: name, Index: &value, Delta: delta}, true
}

func loaderArgumentOrder(name string, count int) []int {
	order := make([]int, count)
	for i := range order {
		order[i] = i
	}
	switch name {
	case "XML_GET", "XML_GET_BYNAME":
		order = []int{0, 1, 3, 2}
	case "XML_REPLACE", "XML_REPLACE_BYNAME":
		if count == 2 {
			order = []int{1, 0}
		} else {
			order = []int{2, 0, 1, 3}
		}
	case "XML_SET", "XML_SET_BYNAME":
		order = []int{0, 1, 3, 4, 2}
	case "ERDNAME", "GETNUM":
		if count >= 3 {
			order = []int{2, 1, 0}
		} else {
			order = []int{1, 0}
		}
	case "CONVERT", "STRCOUNT":
		order = []int{1, 0}
	case "REPLACE":
		if count == 4 {
			order = []int{0, 3, 1, 2}
		}
	case "STRJOIN":
		order = []int{1, 2, 3, 0}
	}
	valid := order[:0]
	for _, index := range order {
		if index >= 0 && index < count {
			valid = append(valid, index)
		}
	}
	return valid
}
