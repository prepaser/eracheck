package analysis

import "github.com/prepaser/eracheck/internal/model"

func methodInteger(ref model.ExpressionReference, index int) (int, bool) {
	if index < 0 || index >= len(ref.Arguments) {
		return 0, false
	}
	argument := ref.Arguments[index]
	return argument.Integer, argument.IntegerKnown
}
