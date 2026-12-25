package state

import (
	"maps"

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
	for _, slot := range s.mapLeaseStates[:s.mapLeaseUsed] {
		clear(slot.values)
	}
	s.mapLeaseUsed = 0
	s.mapLeaseFree = s.mapLeaseFree[:0]
}

func (s *MapStatePool) AcquireMapState(source flowvalue.Env) MapStateLease {
	lease := s.AcquireEmptyMapState(len(source))
	maps.Copy(lease.Values, source)
	return lease
}

func (s *MapStatePool) AcquireEmptyMapState(size int) MapStateLease {
	if s == nil {
		return MapStateLease{Values: make(flowvalue.Env, size), Detached: true}
	}
	// Short functions can bypass fact promotion even with very wide maps.
	if size > 256 {
		s.wideLeases = true
	}
	index := s.mapLeaseUsed
	if n := len(s.mapLeaseFree); n > 0 {
		index = s.mapLeaseFree[n-1]
		s.mapLeaseFree = s.mapLeaseFree[:n-1]
	} else {
		s.mapLeaseUsed++
	}
	reused := index < len(s.mapLeaseStates)
	if !reused {
		s.mapLeaseStates = append(s.mapLeaseStates, mapLeaseSlot{values: make(flowvalue.Env, size)})
	}
	slot := &s.mapLeaseStates[index]
	s.nextEpoch++
	slot.epoch = s.nextEpoch
	s.MapLeaseMetrics.AcquireMapLease(reused, s.mapLeaseUsed-len(s.mapLeaseFree))
	return MapStateLease{scratch: s, Values: slot.values, slot: index, epoch: slot.epoch}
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
	s.mapLeaseStates[lease.slot].epoch = 0
	s.mapLeaseFree = append(s.mapLeaseFree, lease.slot)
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
	if owner == nil || l.scratch != owner || l.slot < 0 || l.slot >= owner.mapLeaseUsed || owner.mapLeaseStates[l.slot].epoch != l.epoch {
		panic("flow: invalid map state lease ownership")
	}
}
