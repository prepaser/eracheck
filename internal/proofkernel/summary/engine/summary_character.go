package engine

import "github.com/prepaser/eracheck/internal/proofkernel/character"

// transferSummaryCharacterCount keeps only a count proven without caller
// input. A call can contribute a count only after the callee has already
// published the same independently certified summary field.
func transferSummaryCharacterCount(
	at int,
	op summaryOperation,
	program summaryProgram,
	function SummaryFunction,
	states map[string]summaryState,
	value *summaryPostValues,
) {
	if next, handled, ok := character.Transition(op.source, value.characterCount, value.characterCountKnown, function.CharacterCatalog); handled {
		value.characterCount, value.characterCountKnown = next, ok
		return
	}
	calls := program.calls[at]
	if len(calls) != 0 || op.unknownCall {
		call, ok := summaryExactCharacterCall(op, calls)
		if !ok {
			value.characterCount, value.characterCountKnown = Unknown(), false
			return
		}
		callee, ok := states[call.Target]
		if !ok || !callee.characterCountCertified || !callee.characterCountKnown {
			value.characterCount, value.characterCountKnown = Unknown(), false
			return
		}
		value.characterCount, value.characterCountKnown = callee.characterCount, true
		return
	}
	if op.effects&summaryEffectCharacter != 0 || op.unknown&summaryEffectCharacter != 0 {
		value.characterCount, value.characterCountKnown = Unknown(), false
	}
}

func summaryExactCharacterCall(op summaryOperation, calls []SummaryCall) (SummaryCall, bool) {
	if key(op.command) != "CALL" || len(calls) != 1 {
		return SummaryCall{}, false
	}
	call := calls[0]
	if call.Optional || call.Tail || call.Target == "" || key(op.target) != key(call.Target) {
		return SummaryCall{}, false
	}
	return call, true
}
