package cfg

import (
	"math/bits"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

// Fact IDs grow as selectors are resolved. Group them by the liveness bit
// for their base, so expiring one variable doesn't sweep every live fact.
type factPruner struct {
	indexes   []int
	groups    map[int][]flowstate.FactID
	preserved map[flowstate.FactID]bool
}

func (p *factPruner) trackPreserved(before, after flowstate.FactState) {
	after.RangeChanges(before, func(id flowstate.FactID, _ flowvalue.Value) bool {
		if p.preserved == nil {
			p.preserved = make(map[flowstate.FactID]bool)
		}
		p.preserved[id] = true
		return true
	})
}

func (p *factPruner) prune(state *flowstate.FactState, before flowstate.FactState, interner *flowstate.FactInterner, live *AbstractLiveness, at, next int) {
	if live == nil || next >= len(live.live) {
		return
	}
	if p.groups == nil {
		p.groups = make(map[int][]flowstate.FactID)
	}
	for len(p.indexes) < len(interner.Names) {
		id := flowstate.FactID(len(p.indexes))
		index, known := live.factIndex(interner.Name(id))
		if known {
			p.groups[index] = append(p.groups[index], id)
		} else {
			index = -1
		}
		p.indexes = append(p.indexes, index)
	}
	target := live.live[next]
	if at >= 0 && at < len(live.live) {
		for word, source := range live.live[at] {
			for dropped := source &^ target[word]; dropped != 0; dropped &= dropped - 1 {
				for _, id := range p.groups[word*64+bits.TrailingZeros64(dropped)] {
					state.Delete(id)
				}
			}
		}
	}
	drop := func(id flowstate.FactID, _ flowvalue.Value) bool {
		if index := p.indexes[id]; index >= 0 && target[index/64]&(uint64(1)<<(index%64)) == 0 {
			state.Delete(id)
		}
		return true
	}
	state.RangeChanges(before, drop)
	// Edge hooks may have restored facts after the last liveness pass.
	for id := range p.preserved {
		drop(id, flowvalue.Value{})
	}
	for _, name := range live.deadArrayFacts(next) {
		if id, ok := interner.Ids[name]; ok {
			state.Delete(id)
		}
	}
}
