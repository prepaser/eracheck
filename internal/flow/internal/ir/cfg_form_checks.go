package ir

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/proofkernel/form"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

// A constant conditional name can contain several FORM parts. Only the
// arguments remain to be evaluated once its value is known to be constant.
func (ir Statement) ConstantConditionalForm(target model.FormTargetRecord, syntax policy.SyntaxPolicy) bool {
	if !ValidStructuredFormCall(target, ir.Statement().Command) {
		return false
	}
	return form.ConstantTarget(ir.Statement().Operands, ir.NamePolicy(), syntax)
}

func ValidTypedFormCall(target model.FormTargetRecord, command string) bool {
	return !target.Structured && matchesFormCall(target, command)
}

func ValidStructuredFormCall(target model.FormTargetRecord, command string) bool {
	return target.Structured && !target.HasSubname && matchesFormCall(target, command)
}

func matchesFormCall(target model.FormTargetRecord, command string) bool {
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
