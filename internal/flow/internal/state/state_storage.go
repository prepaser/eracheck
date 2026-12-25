package state

import (
	"slices"
	"sort"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

const (
	overlayMaxDepth   = 12
	overlayMaxEntries = 48
)

type smallFact struct {
	ID    FactID
	Value flowvalue.Value
}

// Copies share a sorted, immutable snapshot. A write replaces the slice so
// discarded versions can be collected independently of the shared interner.
type SmallStateStorage struct {
	interner   *FactInterner
	facts      []smallFact
	NamePolicy pkpolicy.NamePolicy `json:"-"`
}

func NewSmallStateStorage(initial flowvalue.Env, policy pkpolicy.NamePolicy) SmallStateStorage {
	s := SmallStateStorage{interner: NewFactInterner(), NamePolicy: policy}
	s.interner.Immutable = flowvalue.Env{}
	for key, value := range initial {
		if flowvalue.ImmutableAbstractName(key) {
			s.interner.Immutable[key] = value
			continue
		}
		name, ok := s.mutableName(key)
		if !ok {
			continue
		}
		// A fresh interner issues consecutive IDs. Aliases may normalize to an existing name.
		id := s.interner.Intern(name)
		if int(id) <= len(s.facts) {
			s.facts[id-1].Value = value
		} else {
			s.facts = append(s.facts, smallFact{id, value})
		}
	}
	return s
}

func (s SmallStateStorage) IdentifierPolicy() pkpolicy.NamePolicy { return s.NamePolicy }
func (s SmallStateStorage) MutableLen() int                       { return len(s.facts) }

func (s SmallStateStorage) mutableName(key string) (string, bool) {
	name := flowvalue.StateFactName(s.NamePolicy, key)
	return name, (name != "" || key == "") && !flowvalue.ImmutableAbstractName(name)
}

func (s SmallStateStorage) find(id FactID) (int, bool) {
	at := sort.Search(len(s.facts), func(i int) bool { return s.facts[i].ID >= id })
	return at, at < len(s.facts) && s.facts[at].ID == id
}

func (s SmallStateStorage) LookupFact(key FactKey) (flowvalue.Value, bool) {
	if s.interner == nil {
		return flowvalue.Value{}, false
	}
	name := flowvalue.StateFactName(s.NamePolicy, key.Name)
	if id, ok := s.interner.Ids[name]; ok {
		if at, found := s.find(id); found {
			return s.facts[at].Value, true
		}
	}
	return flowvalue.AbstractLookup(s.interner.Immutable, name)
}

func (s SmallStateStorage) RangeFacts(yield func(FactKey, flowvalue.Value) bool) {
	if s.interner == nil {
		return
	}
	for _, fact := range s.facts {
		if !yield(NewFactKey(s.interner.Name(fact.ID)), fact.Value) {
			return
		}
	}
	for name, value := range s.interner.Immutable {
		if !yield(NewFactKey(name), value) {
			return
		}
	}
}

func (s *SmallStateStorage) SetFact(key FactKey, value flowvalue.Value) {
	name, ok := s.mutableName(key.Name)
	if !ok {
		return
	}
	id := s.interner.Intern(name)
	at, exists := s.find(id)
	if exists {
		if s.facts[at].Value != value {
			s.facts = slices.Clone(s.facts)
			s.facts[at].Value = value
		}
		return
	}
	next := make([]smallFact, len(s.facts)+1)
	copy(next, s.facts[:at])
	next[at] = smallFact{id, value}
	copy(next[at+1:], s.facts[at:])
	s.facts = next
}

func (s *SmallStateStorage) DeleteFact(key FactKey) {
	id, ok := s.interner.Ids[flowvalue.StateFactName(s.NamePolicy, key.Name)]
	if !ok {
		return
	}
	at, exists := s.find(id)
	if !exists {
		return
	}
	next := make([]smallFact, len(s.facts)-1)
	copy(next, s.facts[:at])
	copy(next[at:], s.facts[at+1:])
	s.facts = next
}

func (s *SmallStateStorage) ClearMutableFacts() { s.facts = nil }

func (s *SmallStateStorage) DeleteMatching(match func(string) bool) {
	for i, fact := range s.facts {
		if !match(s.interner.Name(fact.ID)) {
			continue
		}
		next := make([]smallFact, i, len(s.facts)-1)
		copy(next, s.facts[:i])
		for _, rest := range s.facts[i+1:] {
			if !match(s.interner.Name(rest.ID)) {
				next = append(next, rest)
			}
		}
		if len(next) == 0 {
			next = nil
		}
		s.facts = next
		return
	}
}

func (s SmallStateStorage) Join(other *SmallStateStorage) SmallStateStorage {
	if s.interner != other.interner {
		panic("joining different small-state interners")
	}
	joined := make([]smallFact, 0, min(len(s.facts), len(other.facts)))
	right := 0
	for _, left := range s.facts {
		for right < len(other.facts) && other.facts[right].ID < left.ID {
			right++
		}
		if right < len(other.facts) && other.facts[right].ID == left.ID {
			if value := flowvalue.JoinValue(left.Value, other.facts[right].Value); value.Tracked() {
				joined = append(joined, smallFact{left.ID, value})
			}
		} else if alias, ok := MatchingWriteAlias(other, s.interner.Name(left.ID), left.Value); ok {
			joined = append(joined, smallFact{left.ID, flowvalue.JoinValue(left.Value, alias)})
		}
	}
	if len(joined) == 0 {
		joined = nil
	}
	s.facts = joined
	return s
}

func (s SmallStateStorage) Widen(other SmallStateStorage, widen IntervalWidening) SmallStateStorage {
	if other.interner != s.interner {
		panic("widening different small-state interners")
	}
	var next []smallFact
	for i, fact := range other.facts {
		at, exists := s.find(fact.ID)
		if !exists {
			continue
		}
		current := s.facts[at].Value
		var value flowvalue.Value
		if widen == nil {
			value = flowvalue.WidenAbstractValue(current, fact.Value)
		} else {
			value = widen(s.interner.Name(fact.ID), current, fact.Value)
		}
		if value != fact.Value {
			if next == nil {
				next = slices.Clone(other.facts)
			}
			next[i].Value = value
		}
	}
	if next != nil {
		other.facts = next
	}
	return other
}

func (s SmallStateStorage) Equal(other SmallStateStorage) bool {
	return s.interner == other.interner && slices.Equal(s.facts, other.facts)
}

func (s SmallStateStorage) Materialize() flowvalue.Env {
	if s.interner == nil {
		return nil
	}
	out := flowvalue.CloneEnv(s.interner.Immutable)
	for _, fact := range s.facts {
		out[s.interner.Name(fact.ID)] = fact.Value
	}
	return out
}

type OverlayLayer struct {
	parent  *OverlayLayer
	values  map[string]flowvalue.Value
	deleted map[string]struct{}
	depth   uint8
	delta   int
}

type OverlayStateStorage struct {
	Base      flowvalue.Env `json:"-"`
	Immutable flowvalue.Env `json:"-"`
	Layer     *OverlayLayer `json:"-"`
}

func (s OverlayStateStorage) MutableLen() int {
	if s.Layer == nil {
		return len(s.Base)
	}
	return len(s.Base) + s.Layer.delta
}

func (s OverlayStateStorage) Lookup(name string) (flowvalue.Value, bool) {
	for layer := s.Layer; layer != nil; layer = layer.parent {
		if value, ok := layer.values[name]; ok {
			return value, true
		}
		if _, deleted := layer.deleted[name]; deleted {
			return flowvalue.Value{}, false
		}
	}
	value, ok := s.Base[name]
	return value, ok
}

func (s OverlayStateStorage) RangeNames(yield func(string, flowvalue.Value) bool) bool {
	for layer := s.Layer; layer != nil; layer = layer.parent {
		for name, value := range layer.values {
			if s.ShadowedAbove(layer, name) {
				continue
			}
			if !yield(name, value) {
				return false
			}
		}
	}
	for name, value := range s.Base {
		if s.LayerMentions(name) {
			continue
		}
		if !yield(name, value) {
			return false
		}
	}
	return true
}

func (s OverlayStateStorage) RangeFacts(yield func(FactKey, flowvalue.Value) bool) bool {
	for layer := s.Layer; layer != nil; layer = layer.parent {
		for name, value := range layer.values {
			if s.ShadowedAbove(layer, name) {
				continue
			}
			if !yield(NewFactKey(name), value) {
				return false
			}
		}
	}
	for name, value := range s.Base {
		if s.LayerMentions(name) {
			continue
		}
		if !yield(NewFactKey(name), value) {
			return false
		}
	}
	return true
}

func (s OverlayStateStorage) ShadowedAbove(target *OverlayLayer, name string) bool {
	for layer := s.Layer; layer != nil && layer != target; layer = layer.parent {
		if _, ok := layer.values[name]; ok {
			return true
		}
		if _, ok := layer.deleted[name]; ok {
			return true
		}
	}
	return false
}

func (s OverlayStateStorage) LayerMentions(name string) bool {
	for layer := s.Layer; layer != nil; layer = layer.parent {
		if _, ok := layer.values[name]; ok {
			return true
		}
		if _, ok := layer.deleted[name]; ok {
			return true
		}
	}
	return false
}

func (s *OverlayStateStorage) Set(name string, value flowvalue.Value) {
	if s.Layer.values == nil {
		s.Layer.values = map[string]flowvalue.Value{}
	}
	if _, exists := s.Lookup(name); !exists {
		s.Layer.delta++
	}
	delete(s.Layer.deleted, name)
	s.Layer.values[name] = value
}

func (s *OverlayStateStorage) Delete(name string) {
	if _, exists := s.Lookup(name); !exists {
		return
	}
	if s.Layer.deleted == nil {
		s.Layer.deleted = map[string]struct{}{}
	}
	s.Layer.delta--
	delete(s.Layer.values, name)
	s.Layer.deleted[name] = struct{}{}
}

func (s OverlayStateStorage) Clone() OverlayStateStorage {
	parent := s.Layer
	if parent != nil && len(parent.values) == 0 && len(parent.deleted) == 0 {
		parent = parent.parent
	}
	if parent != nil &&
		(int(parent.depth) >= overlayMaxDepth || len(parent.values)+len(parent.deleted) >= overlayMaxEntries) {
		mutable := s.MaterializeMutable()
		return OverlayStateStorage{Base: mutable, Immutable: s.Immutable, Layer: &OverlayLayer{}}
	}
	layer := &OverlayLayer{parent: parent, depth: 1}
	if parent != nil {
		layer.depth = parent.depth + 1
		layer.delta = parent.delta
	}
	return OverlayStateStorage{Base: s.Base, Immutable: s.Immutable, Layer: layer}
}

func (s OverlayStateStorage) MaterializeMutable() flowvalue.Env {
	out := make(flowvalue.Env, len(s.Base))
	s.RangeNames(func(name string, value flowvalue.Value) bool {
		out[name] = value
		return true
	})
	return out
}
