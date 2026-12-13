package lineage

import "github.com/prepaser/eracheck/internal/proofkernel/contracts"

func valueOutput(command string) bool {
	contract := contracts.ExecutionFor(command)
	return !contract.DebugOnly && contract.Operation == contracts.OpPrintValue
}

func formattedOutput(command string) bool {
	contract := contracts.ExecutionFor(command)
	return !contract.DebugOnly && contract.Operation == contracts.OpPrintForm
}

func generatedOutput(command string) bool {
	contract := contracts.ExecutionFor(command)
	return !contract.DebugOnly && contract.Operation == contracts.OpPrintForms
}

func stringOutput(command string) bool {
	contract := contracts.ExecutionFor(command)
	return !contract.DebugOnly && contract.Operation == contracts.OpPrintString
}

func plainOutput(command string) bool {
	contract := contracts.ExecutionFor(command)
	return !contract.DebugOnly && contract.Operation == contracts.OpPrintPlain
}

func outputCommandAvailable(command string, profile EngineProfile, arity int) bool {
	contract, ok := verifierContractForCall(command, VerifierCommandKind, profile, arity)
	return ok && contract.Disposition == "modeled"
}
