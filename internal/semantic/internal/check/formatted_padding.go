package check

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

func (a *Checker) checkFormattedPadding(source model.SourceFile, statement model.StatementID, at model.Location, command string) {
	if !contracts.FormattedArguments(command) {
		return
	}
	body := model.ParseFormattedBody(source.StatementAt(statement).Operands, a.names.Runtime())
	if !body.Complete || body.Invalid || body.Triple {
		return
	}
	invalid := false
	for _, part := range body.Parts {
		if part.Numeric {
			if _, ok := expr.Evaluate(part.Value, nil, nil, nil); !ok {
				return
			}
		} else if _, ok := expr.StringLiteral(part.Value); !ok {
			return
		}
		if part.Width == "" {
			continue
		}
		width, ok := expr.Evaluate(part.Width, nil, nil, nil)
		if !ok {
			return
		}
		if part.Numeric && int32(width) < 0 {
			invalid = true
		}
	}
	if invalid {
		a.result.RuntimeChecks = append(a.result.RuntimeChecks, model.RuntimeDiagnostic{Statement: statement, Candidate: model.DiagnosticCandidate{At: at, Code: "ERA156", Reason: model.DiagnosticFormattedWidth, Message: "numeric formatted width narrows to a negative value"}})
	}
}
