package eval

import (
	"strconv"
	"strings"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
)

func characterSlotUnavailable(state flowstate.Reader, fact string) bool {
	if state == nil {
		return false
	}
	if recording, ok := state.(*RecordingStateReader); ok {
		state = recording.Source
	}
	location := storage.ParseFact(fact)
	if !location.Array || !location.Indexed {
		return false
	}
	rank, character := pkexpr.RuntimeCharacterVariableRankWithPolicy(location.Base, flowstate.ReaderIdentifierPolicy(state))
	if !character {
		_, character = flowstate.CharacterScalarStorage(state, location.Base)
	}
	if !character {
		rank, character = flowstate.DeclaredCharacterArrayRank(state, location.Base)
	}
	if !character || strings.Count(location.Indexes, ":") != rank {
		return false
	}
	index, _, _ := strings.Cut(location.Indexes, ":")
	slot, err := strconv.Atoi(index)
	if err != nil {
		return false
	}
	return characterIndexUnavailable(state, slot)
}

func characterIndexUnavailable(state flowstate.Reader, slot int) bool {
	if slot < 0 || slot != int(int32(slot)) {
		return true
	}
	if recording, ok := state.(*RecordingStateReader); ok {
		state = recording.Source
	}
	count, found := state.LookupFact(flowstate.NewFactKey("CHARANUM"))
	return found && count.Known() && count.Max >= 0 && slot >= count.Max
}
