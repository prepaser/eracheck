package ir

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func ValidTypedFormCall(target model.FormTargetRecord, command string) bool {
	if !target.Complete || target.Ambiguous || target.Operation == model.FormOperationNone ||
		target.Operation == model.FormOperationGoto {
		return false
	}
	operation, optional := FormOperationForCommand(command)
	return operation == target.Operation && optional == target.Optional
}

func FormOperationForCommand(command string) (model.FormOperation, bool) {
	execution := contracts.ExecutionFor(command)
	if execution.Call != contracts.CallForm {
		if command == "TRYCCALLFORMF" {
			return model.FormOperationCallF, true
		}
		return model.FormOperationNone, false
	}
	switch {
	case execution.TailCall:
		return model.FormOperationJump, execution.OptionalCall
	case execution.TargetExpression:
		return model.FormOperationCallF, execution.OptionalCall
	default:
		return model.FormOperationCall, execution.OptionalCall
	}
}

func TypedFormOperation(operation model.FormOperation, optional bool) string {
	var op string
	switch operation {
	case model.FormOperationCall:
		op = "CALL"
	case model.FormOperationCallF:
		op = "CALLF"
	case model.FormOperationJump:
		op = "JUMP"
	}
	if optional {
		return "TRY" + op
	}
	return op
}
