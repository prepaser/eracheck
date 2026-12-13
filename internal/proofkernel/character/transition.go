package character

import (
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func Transition(source string, previous value.Value, known bool, catalog proofsource.CharacterCatalog) (value.Value, bool, bool) {
	command, operands, parsed := sourceCharacterCountCommand(source)
	if !parsed {
		return value.Unknown(), false, false
	}
	if command == "ADDDEFCHARA" {
		return value.Unknown(), true, false
	}
	if command == "DELALLCHARA" {
		next := value.Constant(0)
		return next, true, VerifyCharacterCount(CharacterCountWitness{Source: source, Value: next})
	}
	if !known || !previous.Constant() {
		return value.Unknown(), true, false
	}
	next, ok := transitionValue(command, operands, previous, source, catalog)
	if !ok {
		return value.Unknown(), true, false
	}
	witness := CharacterCountWitness{Source: source, Previous: previous, Value: next, Catalog: catalog}
	return next, true, VerifyCharacterCount(witness)
}

func transitionValue(command string, operands []int, previous value.Value, source string, catalog proofsource.CharacterCatalog) (value.Value, bool) {
	switch command {
	case "ADDVOIDCHARA":
		next, ok := characterCountAdd(previous, 1)
		return value.Constant(next), ok && len(operands) == 0
	case "ADDCHARA", "ADDSPCHARA":
		if len(operands) == 0 {
			return value.Unknown(), false
		}
		ids := make([]int64, len(operands))
		for i, operand := range operands {
			ids[i] = int64(operand)
		}
		if proofsource.VerifyCharacterEffect(proofsource.CharacterEffectWitness{Source: source, Command: command, IDs: ids, Catalog: catalog}) != proofsource.CharacterEffectCertified {
			return value.Unknown(), false
		}
		next, ok := characterCountAdd(previous, len(operands))
		return value.Constant(next), ok
	case "ADDCOPYCHARA":
		next, ok := verifyCharacterCountCopies(previous, operands)
		return value.Constant(next), ok
	case "DELCHARA":
		next, ok := verifyCharacterCountDeletes(previous, operands)
		return value.Constant(next), ok
	case "COPYCHARA", "SWAPCHARA":
		return previous, verifyCharacterCountPreserve(previous, operands)
	case "PICKUPCHARA":
		next, ok := verifyCharacterCountPickup(previous, operands)
		return value.Constant(next), ok
	default:
		return value.Unknown(), false
	}
}
