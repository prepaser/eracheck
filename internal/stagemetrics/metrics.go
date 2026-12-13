package stagemetrics

import (
	"sort"
	"sync"
	"time"
)

// Collector records inclusive phase durations for one analysis. It is only
// enabled for explicit profiling and is independent of analysis results.
type Collector struct {
	mu        sync.Mutex
	values    map[string]time.Duration
	active    int
	observer  Observer
	closeFn   func()
	closeOnce sync.Once
}

var noop = func() {}

func New() *Collector { return &Collector{values: make(map[string]time.Duration)} }

type Event struct {
	Phase         string
	Kind          string
	Counter       string
	Value         uint64
	Depth         int
	Duration      time.Duration
	PhaseDuration time.Duration
	Component     string
	Function      string
	Functions     int
	Nodes         int
	Transfers     uint64
	Changed       uint8
}

func (collector *Collector) Observe(event Event) {
	if collector == nil {
		return
	}
	collector.mu.Lock()
	observer := collector.observer
	collector.mu.Unlock()
	if observer != nil {
		observer(event)
	}
}

func (collector *Collector) Counter(name string, value uint64) {
	if collector == nil {
		return
	}
	collector.Observe(Event{Counter: name, Value: value})
}

func (collector *Collector) setClose(fn func()) {
	if collector == nil {
		return
	}
	collector.mu.Lock()
	collector.closeFn = fn
	collector.mu.Unlock()
}

// Close releases optional observer resources and flushes pending audit state.
func (collector *Collector) Close() {
	if collector == nil {
		return
	}
	collector.closeOnce.Do(func() {
		collector.mu.Lock()
		closeFn := collector.closeFn
		collector.closeFn = nil
		collector.observer = nil
		collector.mu.Unlock()
		if closeFn != nil {
			closeFn()
		}
	})
}

type Observer func(Event)

func NewWithObserver(observer Observer) *Collector {
	return &Collector{values: make(map[string]time.Duration), observer: observer}
}

func (collector *Collector) Begin(phase string) func() {
	if collector == nil {
		return noop
	}
	started := time.Now()
	collector.mu.Lock()
	collector.active++
	depth := collector.active
	observer := collector.observer
	collector.mu.Unlock()
	if observer != nil {
		observer(Event{Phase: phase, Kind: "start", Depth: depth})
	}
	return func() {
		elapsed := time.Since(started)
		collector.mu.Lock()
		collector.values[phase] += elapsed
		if collector.active > 0 {
			collector.active--
		}
		observer := collector.observer
		collector.mu.Unlock()
		if observer != nil {
			observer(Event{Phase: phase, Kind: "end", Depth: depth, Duration: elapsed})
		}
	}
}

type Entry struct {
	Phase    string
	Duration time.Duration
}

func (collector *Collector) Snapshot() []Entry {
	if collector == nil {
		return nil
	}
	collector.mu.Lock()
	entries := make([]Entry, 0, len(collector.values))
	for phase, duration := range collector.values {
		entries = append(entries, Entry{Phase: phase, Duration: duration})
	}
	collector.mu.Unlock()
	sort.Slice(entries, func(i, j int) bool { return entries[i].Phase < entries[j].Phase })
	return entries
}
