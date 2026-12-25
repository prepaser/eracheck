package state

import (
	"maps"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type mapLeaseSlot struct {
	values flowvalue.Env
	epoch  uint64
}

type MapStatePool struct {
	mapStates       []flowvalue.Env
	mapUsed         int
	mapLeaseStates  []mapLeaseSlot
	mapLeaseFree    []int
	mapLeaseUsed    int
	wideLeases      bool
	nextEpoch       uint64
	MapLeaseMetrics *flowreport.Metrics `json:"-"`
}

func (s *MapStatePool) CloneMapState(source flowvalue.Env) flowvalue.Env {
	if s == nil {
		return flowvalue.CloneEnv(source)
	}
	var out flowvalue.Env
	if s.mapUsed < len(s.mapStates) {
		out = s.mapStates[s.mapUsed]
	} else {
		out = make(flowvalue.Env, len(source))
		s.mapStates = append(s.mapStates, out)
	}
	s.mapUsed++
	maps.Copy(out, source)
	return out
}

func (s *MapStatePool) Reset() {
	if s == nil {
		return
	}
	for _, state := range s.mapStates[:s.mapUsed] {
		clear(state)
	}
	s.mapUsed = 0
	// Keep headroom for similar functions and drop surplus maps after a large one.
	keep := max(128, 2*s.mapLeaseUsed)
	s.ResetMapStateLeases()
	if s.wideLeases {
		keep = 0
		s.wideLeases = false
	}
	if len(s.mapLeaseStates) > keep {
		clear(s.mapLeaseStates[keep:])
		s.mapLeaseStates = s.mapLeaseStates[:keep]
	}
}

func (s *MapStatePool) Release() {
	if s == nil {
		return
	}
	clear(s.mapStates)
	s.mapStates = nil
	s.mapUsed = 0
	s.ResetMapStateLeases()
	s.wideLeases = false
	s.mapLeaseStates = nil
	s.mapLeaseFree = nil
}
