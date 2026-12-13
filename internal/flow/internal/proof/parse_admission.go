package proof

import "github.com/prepaser/eracheck/internal/model"

func statementParseFailed(result *WorkResult, statement model.StatementID) bool {
	for _, index := range runtimeCheckIndexes(result, statement) {
		if result.RuntimeChecks[index].ParseFailed {
			return true
		}
	}
	return false
}
