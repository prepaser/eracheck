package cfg

import (
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

const factWideningDelay = 16

type wideningProgress struct {
	lower uint8
	upper uint8
}

type FactWideningTracker struct {
	nodes   map[int]map[string]wideningProgress
	journal *propagationJournal
}

func (t *FactWideningTracker) Value(
	node int,
	name string,
	previous, next flowvalue.Value,
) flowvalue.Value {
	if previous.Kind != flowvalue.IntervalValue || next.Kind != flowvalue.IntervalValue {
		return next
	}
	lower, upper := next.Min < previous.Min, next.Max > previous.Max
	if !lower && !upper {
		return next
	}
	if t.nodes == nil {
		t.nodes = map[int]map[string]wideningProgress{}
	}
	facts := t.nodes[node]
	if facts == nil {
		facts = map[string]wideningProgress{}
		t.nodes[node] = facts
	}
	progress, found := facts[name]
	if t.journal != nil && t.journal.enabled {
		previous := progress
		t.journal.record(func() {
			if found {
				facts[name] = previous
			} else {
				delete(facts, name)
			}
		})
	}
	if lower && progress.lower < factWideningDelay {
		progress.lower++
	}
	if upper && progress.upper < factWideningDelay {
		progress.upper++
	}
	facts[name] = progress
	if lower && progress.lower >= factWideningDelay {
		next.Min = flowir.IntMin()
	}
	if upper && progress.upper >= factWideningDelay {
		next.Max = flowir.IntMax()
	}
	return next
}

func (t *FactWideningTracker) Env(
	node int,
	previous, candidate flowvalue.Env,
) flowvalue.Env {
	for name, next := range candidate {
		if current, ok := previous[name]; ok {
			candidate[name] = t.Value(node, name, current, next)
		}
	}
	return candidate
}

func (t *FactWideningTracker) Facts(
	node int,
	interner *flowstate.FactInterner,
	previous, candidate flowstate.FactState,
) flowstate.FactState {
	out := candidate.Clone()
	for id := flowstate.FactID(1); int(id) < len(interner.Names); id++ {
		current, currentOK := previous.Get(id)
		next, nextOK := candidate.Get(id)
		if !currentOK || !nextOK {
			continue
		}
		if widened := t.Value(node, interner.Name(id), current, next); widened != next {
			out.Set(id, widened)
		}
	}
	return out
}

func (t *FactWideningTracker) Overlay(
	node int,
	previous, candidate floweval.OverlayStateView,
) floweval.OverlayStateView {
	// Merge hands us the fresh result of JoinAbstractState.
	candidate.RangeMutable(func(key flowstate.FactKey, next flowvalue.Value) bool {
		if current, ok := previous.LookupFact(key); ok {
			if widened := t.Value(node, key.Name, current, next); widened != next {
				candidate.SetFact(key, widened)
			}
		}
		return true
	})
	return candidate
}

func (t *FactWideningTracker) Small(
	node int,
	previous, candidate *floweval.SmallStateView,
) *floweval.SmallStateView {
	out := candidate.CloneAbstractState().(*floweval.SmallStateView)
	for _, fact := range candidate.Facts() {
		if at, ok := previous.Find(fact.ID); ok {
			current := previous.Facts()[at].Value
			if widened := t.Value(
				node, candidate.Arena.Interner.Name(fact.ID), current, fact.Value,
			); widened != fact.Value {
				out.SetFact(
					flowstate.NewFactKey(candidate.Arena.Interner.Name(fact.ID)),
					widened,
				)
			}
		}
	}
	return out
}
