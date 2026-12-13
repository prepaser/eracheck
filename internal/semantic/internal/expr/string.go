package expr

import (
	"github.com/prepaser/eracheck/internal/model"
	"strings"
)

func StringLiteral(source string) (string, bool) {
	trimmed := model.TrimSyntaxSpace(source, model.DefaultSyntaxPolicy())
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, trimmed)
	if !ok {
		return "", false
	}
	node, ok := store.Node(id)
	if !ok || node.Kind != model.ExprString {
		return "", false
	}
	if HasFormattedInterpolation(trimmed) {
		return "", false
	}
	return store.Symbol(node.Symbol()), true
}

func HasFormattedInterpolation(source string) bool {
	cursor := model.NewExpressionTokenCursor(source)
	for {
		token, ok := cursor.Pop()
		if !ok {
			return false
		}
		if strings.HasPrefix(token, `@"`) && model.FormattedStringHasInterpolation(token) {
			return true
		}
	}
}
