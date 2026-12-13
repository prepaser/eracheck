package contracts

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func CheckCalls(calls []model.CallReference, closedWorld bool) []model.DiagnosticCandidate {
	var candidates []model.DiagnosticCandidate
	for _, call := range calls {
		candidates = append(candidates, checkCall(call, closedWorld)...)
	}
	return candidates
}

func checkCall(call model.CallReference, closedWorld bool) []model.DiagnosticCandidate {
	if !call.OwnerResolved {
		return nil
	}
	if call.TargetAmbiguous {
		return nil
	}
	if !call.TargetDefined {
		return undefinedCallIssue(call, closedWorld)
	}
	if !call.TargetDefinite {
		return nil
	}
	var candidates []model.DiagnosticCandidate
	if strings.HasSuffix(call.Op, "F") != call.TargetExpression {
		kind := "command"
		if call.TargetExpression {
			kind = "expression"
		}
		candidates = append(candidates, model.DiagnosticCandidate{
			At: call.At, Code: "ERA102", Message: fmt.Sprintf("%s cannot call %s function %q", call.Op, kind, call.Target),
		})
	}
	if call.ArgumentCount > call.ParameterCount {
		candidates = append(candidates, model.DiagnosticCandidate{At: call.At, Code: "ERA139", Message: fmt.Sprintf(
			"%s passes %d arguments to %q, which declares %d",
			call.Op, call.ArgumentCount, call.Target, call.ParameterCount,
		)})
	}
	return candidates
}

func undefinedCallIssue(call model.CallReference, closedWorld bool) []model.DiagnosticCandidate {
	if !closedWorld {
		return nil
	}
	code, message := "ERA100", fmt.Sprintf("undefined function %q", call.Target)
	if call.Optional {
		code, message = "ERA202", fmt.Sprintf("optional function %q is not defined", call.Target)
	}
	return []model.DiagnosticCandidate{{At: call.At, Code: code, Message: message}}
}
