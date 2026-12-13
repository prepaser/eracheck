package check

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func (c *commandCheck) addVarSetBound(code, message string, args []string, stage int) {
	simple := c.argument(args[0]).Actual.Kind == model.ActualName
	for _, arg := range args[1:] {
		if _, ok := model.ParseIntLiteral(arg); ok {
			continue
		}
		if _, err := strconv.ParseInt(strings.TrimSpace(arg), 0, 64); err == nil {
			continue
		}
		if _, ok := semanticStringLiteral(arg); !ok {
			simple = false
			break
		}
	}
	if simple && c.cmd == "VARSET" {
		c.add(code, message)
		return
	}
	var mask uint64
	if c.cmd == "VARSET" {
		for i := 1; i < len(args); i++ {
			mask |= 1 << i
		}
	} else {
		if len(args) > 1 {
			mask |= 1 << 1
		}
		if stage == 4 {
			mask |= 1 << 3
		}
	}
	c.a.result.RuntimeChecks = append(c.a.result.RuntimeChecks, model.RuntimeDiagnostic{
		Statement: c.statementID, Candidate: model.DiagnosticCandidate{At: c.at, Code: code, Message: message},
		ArgumentGuard: model.ArgumentGuardArrayCommand, GuardBuiltin: c.cmd,
		GuardOperands: model.GuardOperands{Mask: mask, Index: stage}, Suppressed: true,
	})
}
