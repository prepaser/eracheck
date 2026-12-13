package defaults

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func (e *Engine) selectedHeaderNames(header model.FunctionHeader) map[string]struct{} {
	names := map[string]struct{}{}
	store := model.NewExprStore()
	var visit func(model.ExprID, bool) bool
	visit = func(id model.ExprID, formal bool) bool {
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
			if strings.Contains(name, "@") {
				return false
			}
			names[e.Policy.Variable(name)] = struct{}{}
			return true
		case model.ExprArray:
			if !formal {
				return false
			}
		case model.ExprUnary:
			op := store.Symbol(node.Symbol())
			if op == "++" || op == "--" || op == "++post" || op == "--post" {
				return false
			}
		case model.ExprBinary, model.ExprConditional:
		default:
			return false
		}
		for _, child := range expressionChildren(&store, node) {
			if !visit(child, false) {
				return false
			}
		}
		return true
	}
	for _, parameter := range header.Parameters {
		for index, source := range []string{parameter.Term, parameter.Default} {
			if source == "" {
				continue
			}
			store.Reset()
			id, ok := model.ParseExpression(&store, source)
			if !ok || !visit(id, index == 0) {
				return nil
			}
		}
	}
	return names
}
