package ir

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
)

func IsFormCall(cmd string) bool {
	return contracts.ExecutionFor(cmd).Call == contracts.CallForm
}

func IsPartialCommand(cmd string) bool {
	execution := contracts.ExecutionFor(cmd)
	return execution.Partial || execution.Operation == contracts.OpUnknown && strings.HasPrefix(cmd, "PRINTDATA")
}
