package check

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) methodArgumentsFailConstruction(ref model.ExpressionReference, spec contracts.BuiltinSpec) bool {
	switch spec.Name {
	case "STRCOUNT":
	case "REPLACE":
		if a.config.Engine != "emuera-1824" {
			return false
		}
	default:
		return false
	}
	store := model.NewExprStore()
	for _, argument := range ref.Arguments {
		if strings.TrimSpace(argument.Source) == "" {
			continue
		}
		if !strings.ContainsAny(argument.Source, "/(%:*") {
			continue
		}
		id, parsed := model.ParseExpression(&store, argument.Source)
		if !parsed {
			return false
		}
		if a.literalDivisionRestructuringRisk(&store, id, nil, true) ||
			reductionPrefixBlockedInPhase(&store, id, a.resolveIntegerCall, a.builtinSpec, true, a.literalArrayReductionFails) {
			return true
		}
	}
	return false
}
