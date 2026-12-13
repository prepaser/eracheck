package check

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func (c *commandCheck) argumentsMayFailConstruction(arguments []string) bool {
	store := model.NewExprStore()
	for _, source := range arguments {
		if !strings.ContainsAny(source, "/%(:*") {
			continue
		}
		store.Reset()
		id, parsed := model.ParseExpression(&store, source)
		if !parsed {
			continue
		}
		if c.a.literalDivisionRestructuringRisk(&store, id, nil, true) ||
			reductionPrefixBlockedInPhase(&store, id, c.a.resolveIntegerCall, c.a.builtinSpec, true, c.a.literalArrayReductionFails) {
			return true
		}
	}
	return false
}

func (c *commandCheck) constructionString(source string) (string, bool) {
	store := model.NewExprStore()
	id, parsed := model.ParseExpression(&store, source)
	if !parsed {
		return "", false
	}
	return c.a.literalConstructionString(&store, id)
}

func (c *commandCheck) addArrayCopyConstructionError(message string) {
	c.add("ERA156", message)
	c.a.result.RuntimeChecks = append(c.a.result.RuntimeChecks, model.RuntimeDiagnostic{
		Statement: c.statementID, Candidate: model.DiagnosticCandidate{At: c.at, Code: "ERA156", Message: message},
		ConstructionFailed: true, Suppressed: true,
	})
}
