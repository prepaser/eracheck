package lineage

import (
	character "github.com/prepaser/eracheck/internal/proofkernel/character"
	source2 "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type CharacterCountWitness = character.CharacterCountWitness
type CharacterEffectStatus = source2.CharacterEffectStatus
type CharacterEffectWitness = source2.CharacterEffectWitness

const (
	CharacterEffectUnknown   = source2.CharacterEffectUnknown
	CharacterEffectCertified = source2.CharacterEffectCertified
	CharacterEffectRejected  = source2.CharacterEffectRejected
)

func VerifyCharacterCount(witness CharacterCountWitness) bool {
	return character.VerifyCharacterCount(witness)
}

func VerifyCharacterCountCopyPrefix(source string, previous Value, argument int, argumentSource string) (Value, bool) {
	return character.VerifyCharacterCountCopyPrefix(source, previous, argument, argumentSource)
}

func VerifyCharacterEffect(witness CharacterEffectWitness) CharacterEffectStatus {
	return source2.VerifyCharacterEffect(witness)
}
