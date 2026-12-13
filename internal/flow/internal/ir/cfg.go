package ir

import "github.com/prepaser/eracheck/internal/contracts"

func ConditionCommand(command string) bool {
	return contracts.ExecutionFor(command).Condition
}
