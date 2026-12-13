package check

import "github.com/prepaser/eracheck/internal/model"

func (c *commandCheck) addDynamicArrayCopyCheck() {
	c.a.result.RuntimeChecks = append(c.a.result.RuntimeChecks, model.RuntimeDiagnostic{
		Statement:     c.statementID,
		Candidate:     model.DiagnosticCandidate{At: c.at, Code: "ERA156"},
		ArgumentGuard: model.ArgumentGuardArrayCopyName,
		GuardBuiltin:  c.cmd,
		Suppressed:    true,
	})
}
