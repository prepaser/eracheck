package expr

import (
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func BuiltinArgumentOrder(name string, count int) []int {
	return contracts.MethodArgumentOrder(name, count, false)
}

func BuiltinArgumentOrderForProfile(name string, count int, profile value.EngineProfile) []int {
	return contracts.MethodArgumentOrder(name, count, profile == value.EngineEmueraEM)
}
