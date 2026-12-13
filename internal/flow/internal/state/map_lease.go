package state

import (
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

// mapStateLease owns one pool-local abstract environment until release. The
// state must not be retained past the pool reset that invalidates it.
type MapStateLease struct {
	scratch  *MapStatePool
	Values   flowvalue.Env `json:"-"`
	slot     int
	epoch    uint64
	Detached bool `json:"-"`
	released bool
}

const nilMapStateLease = "flow: nil map state lease"

func (s *MapStatePool) ResetMapStateLeases() {
	if s == nil {
		return
	}
	for slot, state := range s.mapLeaseStates {
		clear(state)
		s.mapLeaseActive[slot] = false
		s.mapLeaseEpoch[slot]++
	}
	s.mapLeaseFree = s.mapLeaseFree[:0]
	for slot := range s.mapLeaseStates {
		s.mapLeaseFree = append(s.mapLeaseFree, slot)
	}
	s.mapLeaseLive = 0
}

func (s *MapStatePool) AcquireMapState(source flowvalue.Env) MapStateLease {
	lease := s.AcquireEmptyMapState(len(source))
	for name, value := range source {
		lease.Values[name] = value
	}
	return lease
}

func (s *MapStatePool) AcquireEmptyMapState(size int) MapStateLease {
	if s == nil {
		return MapStateLease{Values: make(flowvalue.Env, size), Detached: true}
	}
	var slot int
	reused := false
	if free := len(s.mapLeaseFree); free > 0 {
		slot = s.mapLeaseFree[free-1]
		s.mapLeaseFree = s.mapLeaseFree[:free-1]
		reused = true
	} else {
		slot = len(s.mapLeaseStates)
		s.mapLeaseStates = append(s.mapLeaseStates, make(flowvalue.Env, size))
		s.mapLeaseActive = append(s.mapLeaseActive, false)
		s.mapLeaseEpoch = append(s.mapLeaseEpoch, 0)
	}
	if s.mapLeaseActive[slot] {
		panic("flow: map state lease slot is already active")
	}
	s.mapLeaseActive[slot] = true
	s.mapLeaseEpoch[slot]++
	s.mapLeaseLive++
	s.MapLeaseMetrics.AcquireMapLease(reused, s.mapLeaseLive)
	return MapStateLease{
		scratch: s, Values: s.mapLeaseStates[slot], slot: slot, epoch: s.mapLeaseEpoch[slot],
	}
}

func (s *MapStatePool) ReleaseMapState(lease *MapStateLease) {
	if lease == nil {
		panic(nilMapStateLease)
	}
	lease.AssertActive(s)
	if lease.Detached {
		clear(lease.Values)
		lease.released = true
		return
	}
	clear(lease.Values)
	s.mapLeaseActive[lease.slot] = false
	s.mapLeaseFree = append(s.mapLeaseFree, lease.slot)
	s.mapLeaseLive--
	s.MapLeaseMetrics.ReleaseMapLease()
	lease.released = true
}

func (l *MapStateLease) State() flowvalue.Env {
	if l == nil {
		panic(nilMapStateLease)
	}
	l.AssertActive(l.scratch)
	return l.Values
}

func (l *MapStateLease) Release() {
	if l == nil {
		panic(nilMapStateLease)
	}
	l.scratch.ReleaseMapState(l)
}

func (l *MapStateLease) AssertActive(owner *MapStatePool) {
	if l.released {
		panic("flow: released map state lease")
	}
	if l.Detached {
		if owner != nil {
			panic("flow: detached map state lease has an owner")
		}
		return
	}
	if owner == nil || l.scratch != owner || l.slot < 0 || l.slot >= len(owner.mapLeaseStates) ||
		!owner.mapLeaseActive[l.slot] || owner.mapLeaseEpoch[l.slot] != l.epoch {
		panic("flow: invalid map state lease ownership")
	}
}
