package state

import (
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
)

type FactID uint32

const FactPageSize = 32

type FactFamily uint8

const (
	FactScalar FactFamily = iota
	FactArray
	FactResource
	FactCharacter
	FactEngine
)

type FactInterner struct {
	Ids        map[string]FactID `json:"-"`
	Names      []string          `json:"-"`
	families   [5][]FactID
	Immutable  flowvalue.Env       `json:"-"`
	NamePolicy pkpolicy.NamePolicy `json:"-"`
}

func NewFactInterner() *FactInterner {
	return &FactInterner{Ids: map[string]FactID{}, Names: []string{""}}
}

func (i *FactInterner) Intern(name string) FactID {
	if id, ok := i.Ids[name]; ok {
		return id
	}
	id := FactID(len(i.Names))
	i.Ids[name] = id
	i.Names = append(i.Names, name)
	family := ClassifyFactFamily(name)
	i.families[family] = append(i.families[family], id)
	return id
}

func (i *FactInterner) Name(id FactID) string {
	if int(id) >= len(i.Names) {
		return ""
	}
	return i.Names[id]
}

func ClassifyFactFamily(name string) FactFamily {
	switch {
	case strings.HasPrefix(name, storage.ArrayPrefix):
		if flowvalue.CharacterArrayFact(name) {
			return FactCharacter
		}
		return FactArray
	case strings.HasPrefix(name, "$RESOURCE:"), strings.HasPrefix(name, "$STATE:"):
		return FactResource
	case name == "CHARANUM":
		return FactCharacter
	case name == "RESULT", name == "RESULTS", name == "ISTIMEOUT", name == "LINECOUNT", name == flowvalue.AbstractAlignmentFact:
		return FactEngine
	default:
		return FactScalar
	}
}

type factPage struct {
	values  [FactPageSize]flowvalue.Value
	present uint32
}

type FactState struct {
	pages []*factPage
}

func (s FactState) Clone() FactState {
	return FactState{pages: append([]*factPage(nil), s.pages...)}
}

func (s FactState) Get(id FactID) (flowvalue.Value, bool) {
	page, slot := factPosition(id)
	if page >= len(s.pages) || s.pages[page] == nil ||
		s.pages[page].present&(uint32(1)<<slot) == 0 {
		return flowvalue.Value{}, false
	}
	return s.pages[page].values[slot], true
}

func (s *FactState) Set(id FactID, value flowvalue.Value) {
	page, slot := factPosition(id)
	s.EnsurePage(page)
	next := cloneFactPage(s.pages[page])
	next.values[slot] = value
	next.present |= uint32(1) << slot
	s.pages[page] = next
}

func (s *FactState) Delete(id FactID) {
	page, slot := factPosition(id)
	if page >= len(s.pages) || s.pages[page] == nil ||
		s.pages[page].present&(uint32(1)<<slot) == 0 {
		return
	}
	next := cloneFactPage(s.pages[page])
	next.present &^= uint32(1) << slot
	next.values[slot] = flowvalue.Value{}
	if next.present == 0 {
		s.pages[page] = nil
	} else {
		s.pages[page] = next
	}
}

func (s *FactState) Invalidate(i *FactInterner, family FactFamily) {
	for _, id := range i.families[family] {
		s.Delete(id)
	}
}

func (s FactState) Materialize(i *FactInterner) flowvalue.Env {
	count := 0
	for _, page := range s.pages {
		if page != nil {
			count += popcount32(page.present)
		}
	}
	out := make(flowvalue.Env, count+len(i.Immutable))
	s.MaterializeInto(i, out)
	return out
}

func (s FactState) MaterializeInto(i *FactInterner, out flowvalue.Env) {
	for name, value := range i.Immutable {
		out[name] = value
	}
	for pageIndex, page := range s.pages {
		if page == nil {
			continue
		}
		for slot := 0; slot < FactPageSize; slot++ {
			if page.present&(uint32(1)<<slot) == 0 {
				continue
			}
			id := FactID(pageIndex*FactPageSize + slot)
			out[i.Name(id)] = page.values[slot]
		}
	}
}

func FactStateFromEnv(i *FactInterner, env flowvalue.Env, base FactState) FactState {
	editor := factPageEditor{
		state:   FactState{pages: append([]*factPage(nil), base.pages...)},
		changed: map[int]*factPage{},
	}
	seen := make(map[int]uint32, len(editor.state.pages))
	for name, value := range env {
		id := i.Intern(name)
		page, slot := factPosition(id)
		seen[page] |= uint32(1) << slot
		if current, ok := base.Get(id); ok && current == value {
			continue
		}
		next := editor.Page(page)
		next.values[slot] = value
		next.present |= uint32(1) << slot
	}
	editor.DeleteUnseen(seen)
	return editor.state
}

type factPageEditor struct {
	state   FactState
	changed map[int]*factPage
}

func (e *factPageEditor) Page(index int) *factPage {
	if current := e.changed[index]; current != nil {
		return current
	}
	for len(e.state.pages) <= index {
		e.state.pages = append(e.state.pages, nil)
	}
	next := cloneFactPage(e.state.pages[index])
	e.changed[index] = next
	e.state.pages[index] = next
	return next
}

func (e *factPageEditor) DeleteUnseen(seen map[int]uint32) {
	for page, current := range e.state.pages {
		if current == nil {
			continue
		}
		missing := current.present &^ seen[page]
		if missing == 0 {
			continue
		}
		next := e.Page(page)
		next.present &^= missing
		clearMissingFactValues(next, missing)
		if next.present == 0 {
			e.state.pages[page] = nil
		}
	}
}

func clearMissingFactValues(page *factPage, missing uint32) {
	for slot := 0; slot < FactPageSize; slot++ {
		if missing&(uint32(1)<<slot) != 0 {
			page.values[slot] = flowvalue.Value{}
		}
	}
}

func JoinFactStates(interner *FactInterner, left, right FactState) FactState {
	size := max(len(left.pages), len(right.pages))
	out := FactState{pages: make([]*factPage, size)}
	for page := 0; page < size; page++ {
		var l, r *factPage
		if page < len(left.pages) {
			l = left.pages[page]
		}
		if page < len(right.pages) {
			r = right.pages[page]
		}
		switch {
		case l == r:
			out.pages[page] = l
		case l == nil || r == nil:
			continue
		default:
			out.pages[page] = joinFactPages(interner, page, l, r)
		}
	}
	return out
}

func EqualFactStates(left, right FactState) bool {
	size := max(len(left.pages), len(right.pages))
	for page := 0; page < size; page++ {
		if !equalOptionalFactPages(factPageAt(left, page), factPageAt(right, page)) {
			return false
		}
	}
	return true
}

func factPageAt(state FactState, page int) *factPage {
	if page >= len(state.pages) {
		return nil
	}
	return state.pages[page]
}

func equalOptionalFactPages(left, right *factPage) bool {
	if left == right {
		return true
	}
	return left != nil && right != nil && equalFactPages(left, right)
}

func WidenFactState(interner *FactInterner, previous, candidate FactState) FactState {
	out := candidate.Clone()
	for id := FactID(1); int(id) < len(interner.Names); id++ {
		current, currentOK := previous.Get(id)
		next, nextOK := candidate.Get(id)
		if !currentOK || !nextOK {
			continue
		}
		if widened := flowvalue.WidenAbstractValue(current, next); widened != next {
			out.Set(id, widened)
		}
	}
	return out
}

func joinFactPages(interner *FactInterner, pageIndex int, left, right *factPage) *factPage {
	present := left.present & right.present
	if present == 0 {
		return nil
	}
	out := &factPage{}
	for slot := 0; slot < FactPageSize; slot++ {
		if present&(uint32(1)<<slot) == 0 {
			continue
		}
		leftValue, rightValue := left.values[slot], right.values[slot]
		id := FactID(pageIndex*FactPageSize + slot)
		if interner.Name(id) == flowvalue.AbstractFactsKey &&
			leftValue.Metadata != nil &&
			leftValue.Metadata == rightValue.Metadata {
			leftValue.Min = min(leftValue.Min, rightValue.Min)
			out.values[slot] = leftValue
			out.present |= uint32(1) << slot
			continue
		}
		value := flowvalue.JoinValue(leftValue, rightValue)
		if value.Tracked() {
			out.values[slot] = value
			out.present |= uint32(1) << slot
		}
	}
	if out.present == 0 {
		return nil
	}
	if equalFactPages(out, left) {
		return left
	}
	if equalFactPages(out, right) {
		return right
	}
	return out
}

func equalFactPages(left, right *factPage) bool {
	if left.present != right.present {
		return false
	}
	for slot := 0; slot < FactPageSize; slot++ {
		if left.present&(uint32(1)<<slot) != 0 && left.values[slot] != right.values[slot] {
			return false
		}
	}
	return true
}

func factPosition(id FactID) (int, uint) {
	return int(id) / FactPageSize, uint(id) % FactPageSize
}

func (s *FactState) EnsurePage(page int) {
	for len(s.pages) <= page {
		s.pages = append(s.pages, nil)
	}
}

func cloneFactPage(page *factPage) *factPage {
	if page == nil {
		return &factPage{}
	}
	next := *page
	return &next
}

func popcount32(value uint32) int {
	value -= (value >> 1) & 0x55555555
	value = (value & 0x33333333) + ((value >> 2) & 0x33333333)
	return int((((value + (value >> 4)) & 0x0F0F0F0F) * 0x01010101) >> 24)
}
