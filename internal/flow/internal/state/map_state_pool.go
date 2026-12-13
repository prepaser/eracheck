package state

import (
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type MapStatePool struct {
	mapStates       []flowvalue.Env
	mapUsed         int
	mapLeaseStates  []flowvalue.Env
	mapLeaseActive  []bool
	mapLeaseEpoch   []uint64
	mapLeaseFree    []int
	mapLeaseLive    int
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
	for name, value := range source {
		out[name] = value
	}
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
	s.ResetMapStateLeases()
}

func (s *MapStatePool) Release() {
	if s == nil {
		return
	}
	clear(s.mapStates)
	s.mapStates = nil
	s.mapUsed = 0
	for _, state := range s.mapLeaseStates {
		clear(state)
	}
	s.mapLeaseStates = nil
	s.mapLeaseActive = nil
	s.mapLeaseEpoch = nil
	s.mapLeaseFree = nil
	s.mapLeaseLive = 0
}
