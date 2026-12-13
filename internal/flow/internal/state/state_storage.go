package state

import (
	"sort"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

const (
	overlayMaxDepth   = 12
	overlayMaxEntries = 48
)

func btoi(value bool) int {
	if value {
		return 1
	}
	return 0
}

type smallFact struct {
	ID    FactID          `json:"-"`
	Value flowvalue.Value `json:"-"`
}

type SmallStateArena struct {
	Interner *FactInterner `json:"-"`
	entries  []smallFact
}

type SmallStateStorage struct {
	Arena        *SmallStateArena `json:"-"`
	start, count uint32
}

func (s SmallStateStorage) Facts() []smallFact {
	if s.Arena == nil || s.count == 0 {
		return nil
	}
	return s.Arena.entries[int(s.start):int(s.start+s.count)]
}

func (s SmallStateStorage) Find(id FactID) (int, bool) {
	facts := s.Facts()
	at := sort.Search(len(facts), func(i int) bool { return facts[i].ID >= id })
	return at, at < len(facts) && facts[at].ID == id
}

func (s SmallStateStorage) Lookup(name string) (flowvalue.Value, bool) {
	if s.Arena == nil || s.Arena.Interner == nil {
		return flowvalue.Value{}, false
	}
	if id, ok := s.Arena.Interner.Ids[name]; ok {
		if at, found := s.Find(id); found {
			return s.Facts()[at].Value, true
		}
	}
	return flowvalue.AbstractLookup(s.Arena.Interner.Immutable, name)
}

func (s SmallStateStorage) RangeFacts(yield func(FactKey, flowvalue.Value) bool) {
	seen := map[string]bool{}
	for _, fact := range s.Facts() {
		name := s.Arena.Interner.Name(fact.ID)
		seen[name] = true
		if !yield(NewFactKey(name), fact.Value) {
			return
		}
	}
	if s.Arena == nil || s.Arena.Interner == nil {
		return
	}
	for name, value := range s.Arena.Interner.Immutable {
		if !seen[name] && !yield(NewFactKey(name), value) {
			return
		}
	}
}

func (s *SmallStateStorage) Replace(facts []smallFact) {
	if len(facts) == 0 {
		s.start, s.count = 0, 0
		return
	}
	s.start = uint32(len(s.Arena.entries))
	s.count = uint32(len(facts))
	s.Arena.entries = append(s.Arena.entries, facts...)
}

func (s *SmallStateStorage) Set(name string, value flowvalue.Value) {
	id := s.Arena.Interner.Intern(name)
	at, exists := s.Find(id)
	current := s.Facts()
	next := make([]smallFact, len(current)+btoi(!exists))
	copy(next, current[:at])
	next[at] = smallFact{ID: id, Value: value}
	if exists {
		copy(next[at+1:], current[at+1:])
	} else {
		copy(next[at+1:], current[at:])
	}
	s.Replace(next)
}

func (s *SmallStateStorage) Delete(name string) {
	id, ok := s.Arena.Interner.Ids[name]
	if !ok {
		return
	}
	at, exists := s.Find(id)
	if !exists {
		return
	}
	current := s.Facts()
	next := make([]smallFact, len(current)-1)
	copy(next, current[:at])
	copy(next[at:], current[at+1:])
	s.Replace(next)
}

func (s *SmallStateStorage) Clear() {
	s.start, s.count = 0, 0
}

func (s *SmallStateStorage) DeleteMatching(match func(string) bool) {
	next := make([]smallFact, 0, len(s.Facts()))
	for _, fact := range s.Facts() {
		if !match(s.Arena.Interner.Name(fact.ID)) {
			next = append(next, fact)
		}
	}
	s.Replace(next)
}

func (s SmallStateStorage) Clone() SmallStateStorage {
	return s
}

func (s SmallStateStorage) Join(other SmallStateStorage) SmallStateStorage {
	if other.Arena != s.Arena {
		panic("joining different small-state arenas")
	}
	leftFacts, rightFacts := s.Facts(), other.Facts()
	joined := make([]smallFact, 0, min(len(leftFacts), len(rightFacts)))
	for left, right := 0, 0; left < len(leftFacts) && right < len(rightFacts); {
		switch {
		case leftFacts[left].ID < rightFacts[right].ID:
			left++
		case leftFacts[left].ID > rightFacts[right].ID:
			right++
		default:
			value := flowvalue.JoinValue(leftFacts[left].Value, rightFacts[right].Value)
			if value.Tracked() {
				joined = append(joined, smallFact{ID: leftFacts[left].ID, Value: value})
			}
			left++
			right++
		}
	}
	out := SmallStateStorage{Arena: s.Arena}
	out.Replace(joined)
	return out
}

func (s SmallStateStorage) Widen(other SmallStateStorage) SmallStateStorage {
	if other.Arena != s.Arena {
		panic("widening different small-state arenas")
	}
	out := other.Clone()
	for _, fact := range other.Facts() {
		if at, exists := s.Find(fact.ID); exists {
			value := flowvalue.WidenAbstractValue(s.Facts()[at].Value, fact.Value)
			if value != fact.Value {
				out.SetID(fact.ID, value)
			}
		}
	}
	return out
}

func (s *SmallStateStorage) SetID(id FactID, value flowvalue.Value) {
	at, exists := s.Find(id)
	if !exists {
		return
	}
	next := append([]smallFact(nil), s.Facts()...)
	next[at].Value = value
	s.Replace(next)
}

func (s SmallStateStorage) Equal(other SmallStateStorage) bool {
	if s.Arena != other.Arena || s.count != other.count {
		return false
	}
	leftFacts, rightFacts := s.Facts(), other.Facts()
	for i := range leftFacts {
		if leftFacts[i] != rightFacts[i] {
			return false
		}
	}
	return true
}

func (s SmallStateStorage) Materialize() flowvalue.Env {
	if s.Arena == nil || s.Arena.Interner == nil {
		return nil
	}
	out := flowvalue.CloneEnv(s.Arena.Interner.Immutable)
	for _, fact := range s.Facts() {
		out[s.Arena.Interner.Name(fact.ID)] = fact.Value
	}
	return out
}

type OverlayLayer struct {
	parent  *OverlayLayer
	values  map[string]flowvalue.Value
	deleted map[string]struct{}
	depth   uint8
	entries uint16
}

type OverlayStateStorage struct {
	Base      flowvalue.Env `json:"-"`
	Immutable flowvalue.Env `json:"-"`
	Layer     *OverlayLayer `json:"-"`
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
	if _, exists := s.Layer.values[name]; !exists {
		if _, deleted := s.Layer.deleted[name]; !deleted {
			s.Layer.entries++
		}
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
	if _, exists := s.Layer.deleted[name]; !exists {
		if _, value := s.Layer.values[name]; !value {
			s.Layer.entries++
		}
	}
	delete(s.Layer.values, name)
	s.Layer.deleted[name] = struct{}{}
}

func (s OverlayStateStorage) Clone() OverlayStateStorage {
	parent := s.Layer
	if parent != nil && len(parent.values) == 0 && len(parent.deleted) == 0 {
		parent = parent.parent
	}
	if parent != nil &&
		(int(parent.depth) >= overlayMaxDepth || int(parent.entries) >= overlayMaxEntries) {
		mutable := s.MaterializeMutable()
		return OverlayStateStorage{Base: mutable, Immutable: s.Immutable, Layer: &OverlayLayer{}}
	}
	depth := uint8(1)
	if parent != nil {
		depth = parent.depth + 1
	}
	return OverlayStateStorage{
		Base: s.Base, Immutable: s.Immutable,
		Layer: &OverlayLayer{parent: parent, depth: depth},
	}
}

func (s OverlayStateStorage) MaterializeMutable() flowvalue.Env {
	out := make(flowvalue.Env, len(s.Base))
	s.RangeNames(func(name string, value flowvalue.Value) bool {
		out[name] = value
		return true
	})
	return out
}
