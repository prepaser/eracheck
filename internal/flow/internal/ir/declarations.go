package ir

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

func IsFormCall(cmd string) bool {
	return contracts.ExecutionFor(cmd).Call == contracts.CallForm
}

func IsPartialCommand(cmd string) bool {
	execution := contracts.ExecutionFor(cmd)
	return execution.Partial || execution.Operation == contracts.OpUnknown && runtimelex.PrintDataCommand(cmd)
}
