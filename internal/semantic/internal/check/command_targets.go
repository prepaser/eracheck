package check

import (
	"fmt"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func CheckReadonlyAssignment(at model.Location, name string, shadowed bool) []model.DiagnosticCandidate {
	if shadowed || !contracts.ReadonlyBuiltinVariable(name) {
		return nil
	}
	return []model.DiagnosticCandidate{{
		At: at, Code: "ERA216", Message: fmt.Sprintf("assignment to read-only built-in variable %q", name),
	}}
}

func CheckConstAssignment(at model.Location, name string, constant bool) []model.DiagnosticCandidate {
	if name == "" || !constant {
		return nil
	}
	return []model.DiagnosticCandidate{{
		At: at, Code: "ERA134", Message: fmt.Sprintf("assignment to CONST %q", name),
	}}
}
