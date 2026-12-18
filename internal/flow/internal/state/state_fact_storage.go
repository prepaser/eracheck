package state

import (
	"maps"
	"math/bits"
	"strings"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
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
	stable            map[treePosition]factPair
	joins             map[treePosition]factJoin
	Ids               map[string]FactID `json:"-"`
	Names             []string          `json:"-"`
	families          [5][]FactID
	arrays            map[string][]FactID
	characterElements []FactID
	qualified         []FactID
	Immutable         flowvalue.Env       `json:"-"`
	NamePolicy        pkpolicy.NamePolicy `json:"-"`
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
	if strings.Contains(name, "@") {
		i.qualified = append(i.qualified, id)
	}
	family := ClassifyFactFamily(name)
	i.families[family] = append(i.families[family], id)
	if location := storage.ParseFact(name); location.Array && location.Indexed {
		if i.arrays == nil {
			i.arrays = make(map[string][]FactID)
		}
		i.arrays[location.Base] = append(i.arrays[location.Base], id)
		if spec, known := contracts.SystemVariable(location.Base); known && spec.Storage == contracts.VariableCharacter {
			i.characterElements = append(i.characterElements, id)
		}
	}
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

type factNode struct {
	children [32]*factNode
	page     *factPage
}

type FactState struct {
	root   *factNode
	height uint8
}

func (s FactState) Clone() FactState { return s }

func (s FactState) Get(id FactID) (flowvalue.Value, bool) {
	page, slot := factPosition(id)
	n := s.page(page)
	if n == nil || n.present&(uint32(1)<<slot) == 0 {
		return flowvalue.Value{}, false
	}
	return n.values[slot], true
}

func (s FactState) page(index int) *factPage {
	if s.root == nil || uint64(index)>>uint(5*s.height) != 0 {
		return nil
	}
	n := s.root
	for h := s.height; h > 0; h-- {
		n = n.children[(uint(index)>>uint(5*(h-1)))&31]
		if n == nil {
			return nil
		}
	}
	return n.page
}

func (s *FactState) Set(id FactID, v flowvalue.Value) {
	if old, ok := s.Get(id); ok && old == v {
		return
	}
	index, slot := factPosition(id)
	page := cloneFactPage(s.page(index))
	page.values[slot] = v
	page.present |= uint32(1) << slot
	s.replace(index, page)
}

func (s *FactState) Delete(id FactID) {
	index, slot := factPosition(id)
	old := s.page(index)
	if old == nil || old.present&(uint32(1)<<slot) == 0 {
		return
	}
	page := cloneFactPage(old)
	page.present &^= uint32(1) << slot
	page.values[slot] = flowvalue.Value{}
	if page.present == 0 {
		page = nil
	}
	s.replace(index, page)
}

func (s *FactState) replace(index int, page *factPage) {
	for s.root != nil && uint64(index)>>uint(5*s.height) != 0 {
		root := &factNode{}
		root.children[0] = s.root
		s.root = root
		s.height++
	}
	if s.root == nil && page != nil {
		for uint64(index)>>uint(5*s.height) != 0 {
			s.height++
		}
	}
	s.root = replaceFactNode(s.root, s.height, index, page)
	s.compact()
}

func replaceFactNode(old *factNode, height uint8, index int, page *factPage) *factNode {
	if height == 0 {
		if page == nil {
			return nil
		}
		return &factNode{page: page}
	}
	var node factNode
	if old != nil {
		node = *old
	}
	slot := (uint(index) >> uint(5*(height-1))) & 31
	node.children[slot] = replaceFactNode(node.children[slot], height-1, index, page)
	for _, child := range node.children {
		if child != nil {
			return &node
		}
	}
	return nil
}

func (s *FactState) compact() {
	for s.root != nil && s.height > 0 {
		if s.root.children[0] == nil {
			break
		}
		found := false
		for _, child := range s.root.children[1:] {
			if child != nil {
				found = true
				break
			}
		}
		if found {
			break
		}
		s.root = s.root.children[0]
		s.height--
	}
	if s.root == nil {
		s.height = 0
	}
}

// Range visits the facts present at the start of the call, in ID order.
func (s FactState) Range(visit func(FactID, flowvalue.Value) bool) {
	if visit != nil {
		rangeFactNodes(s.root, s.height, 0, visit)
	}
}

// RangeChanges visits present facts that differ from previous in ID order.
func (s FactState) RangeChanges(previous FactState, visit func(FactID, flowvalue.Value) bool) {
	if visit == nil {
		return
	}
	height := max(s.height, previous.height)
	rangeChangedFactNodes(alignFactRoot(s.root, s.height, height), alignFactRoot(previous.root, previous.height, height), height, 0, visit)
}

func rangeChangedFactNodes(current, previous *factNode, height uint8, base uint64, visit func(FactID, flowvalue.Value) bool) bool {
	if current == nil || current == previous {
		return true
	}
	if previous == nil {
		return rangeFactNodes(current, height, base, visit)
	}
	if height == 0 {
		a, b := current.page, previous.page
		for remaining := a.present; remaining != 0; remaining &= remaining - 1 {
			slot := bits.TrailingZeros32(remaining)
			if b.present&(uint32(1)<<slot) != 0 && a.values[slot] == b.values[slot] {
				continue
			}
			if !visit(FactID(base*FactPageSize+uint64(slot)), a.values[slot]) {
				return false
			}
		}
		return true
	}
	shift := uint(5 * (height - 1))
	for i, child := range current.children {
		if child != nil && !rangeChangedFactNodes(child, previous.children[i], height-1, base+(uint64(i)<<shift), visit) {
			return false
		}
	}
	return true
}

func rangeFactNodes(n *factNode, height uint8, base uint64, visit func(FactID, flowvalue.Value) bool) bool {
	if n == nil {
		return true
	}
	if height == 0 {
		page := n.page
		if page == nil {
			return true
		}
		for present := page.present; present != 0; present &= present - 1 {
			slot := bits.TrailingZeros32(present)
			if !visit(FactID(base*FactPageSize+uint64(slot)), page.values[slot]) {
				return false
			}
		}
		return true
	}
	shift := uint(5 * (height - 1))
	for slot, child := range n.children {
		if child != nil && !rangeFactNodes(child, height-1, base+(uint64(slot)<<shift), visit) {
			return false
		}
	}
	return true
}

// Calls only need to inspect the qualified names that can refer to another frame.
func RangeQualifiedFacts(reader Reader, yield func(FactKey, flowvalue.Value) bool) {
	if indexed, ok := reader.(interface {
		RangeQualifiedFacts(func(FactKey, flowvalue.Value) bool)
	}); ok {
		indexed.RangeQualifiedFacts(yield)
		return
	}
	reader.RangeFacts(func(key FactKey, value flowvalue.Value) bool {
		return !strings.Contains(key.Name, "@") || yield(key, value)
	})
}

func (s FactState) RangeQualified(i *FactInterner, yield func(FactKey, flowvalue.Value) bool) {
	for _, id := range i.qualified {
		if value, ok := s.Get(id); ok && !yield(NewFactKey(i.Name(id)), value) {
			return
		}
	}
}

func (s *FactState) InvalidateArray(i *FactInterner, base string) {
	for _, id := range i.arrays[base] {
		s.Delete(id)
	}
}

func (s *FactState) InvalidateCharacterElements(i *FactInterner, matches func(string) bool) {
	for _, id := range i.characterElements {
		if matches(i.Name(id)) {
			s.Delete(id)
		}
	}
}

func (s *FactState) Invalidate(i *FactInterner, family FactFamily) {
	for _, id := range i.families[family] {
		s.Delete(id)
	}
}

func (s FactState) Materialize(i *FactInterner) flowvalue.Env {
	out := make(flowvalue.Env, len(i.Immutable))
	s.MaterializeInto(i, out)
	return out
}

func (s FactState) MaterializeInto(i *FactInterner, out flowvalue.Env) {
	maps.Copy(out, i.Immutable)
	s.Range(func(id FactID, value flowvalue.Value) bool { out[i.Name(id)] = value; return true })
}

func FactStateFromEnv(i *FactInterner, env flowvalue.Env, base FactState) FactState {
	editor := factPageEditor{state: base, changed: map[int]*factPage{}}
	seen := map[int]uint32{}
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
	for index, page := range editor.changed {
		if page.present == 0 {
			page = nil
		}
		editor.state.replace(index, page)
	}
	return editor.state
}

type factPageEditor struct {
	state   FactState
	changed map[int]*factPage
}

func (e *factPageEditor) Page(index int) *factPage {
	if page := e.changed[index]; page != nil {
		return page
	}
	page := cloneFactPage(e.state.page(index))
	e.changed[index] = page
	return page
}

func (e *factPageEditor) DeleteUnseen(seen map[int]uint32) {
	rangeFactPages(e.state.root, e.state.height, 0, func(index int, current *factPage) {
		if changed := e.changed[index]; changed != nil {
			current = changed
		}
		missing := current.present &^ seen[index]
		if missing == 0 {
			return
		}
		next := e.Page(index)
		next.present &^= missing
		clearMissingFactValues(next, missing)
	})
}

func rangeFactPages(n *factNode, height uint8, base uint64, visit func(int, *factPage)) {
	if n == nil {
		return
	}
	if height == 0 {
		if n.page != nil {
			visit(int(base), n.page)
		}
		return
	}
	shift := uint(5 * (height - 1))
	for slot, child := range n.children {
		if child != nil {
			rangeFactPages(child, height-1, base+(uint64(slot)<<shift), visit)
		}
	}
}

func clearMissingFactValues(page *factPage, missing uint32) {
	for missing != 0 {
		slot := bits.TrailingZeros32(missing)
		page.values[slot] = flowvalue.Value{}
		missing &= missing - 1
	}
}

func alignFactRoot(n *factNode, height, target uint8) *factNode {
	for n != nil && height < target {
		next := &factNode{}
		next.children[0] = n
		n = next
		height++
	}
	return n
}

// Keep only the latest pair per tree position. A loop can revisit a long
// sequence of states that differ in one page but share the same join inputs
// in every other subtree.
type treePosition struct {
	base   uint64
	height uint8
}

type factPair struct {
	previous, candidate *factNode
}

type factJoin struct {
	left, right, result *factNode
}

// Even shared pages must acquire join provenance, just like unshared values.
func JoinFactStates(interner *FactInterner, left, right FactState) FactState {
	height := max(left.height, right.height)
	root := joinFactNodes(interner, alignFactRoot(left.root, left.height, height), alignFactRoot(right.root, right.height, height), height, 0)
	out := FactState{root: root, height: height}
	out.compact()
	return out
}

func joinFactNodes(interner *FactInterner, left, right *factNode, height uint8, base uint64) *factNode {
	if left == nil || right == nil {
		return nil
	}
	key := treePosition{base, height}
	if last := interner.joins[key]; last.left == left && last.right == right {
		return last.result
	}
	joined := mergeFactNodes(interner, left, right, height, base)
	if interner.joins == nil {
		interner.joins = make(map[treePosition]factJoin)
	}
	interner.joins[key] = factJoin{left, right, joined}
	return joined
}

func mergeFactNodes(interner *FactInterner, left, right *factNode, height uint8, base uint64) *factNode {
	if height == 0 {
		page := joinFactPages(interner, int(base), left.page, right.page)
		if page == nil {
			return nil
		}
		if page == left.page {
			return left
		}
		if page == right.page {
			return right
		}
		return &factNode{page: page}
	}
	var out factNode
	sameLeft, sameRight, nonempty := true, true, false
	shift := uint(5 * (height - 1))
	for i := range out.children {
		child := joinFactNodes(interner, left.children[i], right.children[i], height-1, base+(uint64(i)<<shift))
		out.children[i] = child
		sameLeft = sameLeft && child == left.children[i]
		sameRight = sameRight && child == right.children[i]
		nonempty = nonempty || child != nil
	}
	if !nonempty {
		return nil
	}
	if sameLeft {
		return left
	}
	if sameRight {
		return right
	}
	return &out
}

func EqualFactStates(left, right FactState) bool {
	if left.height != right.height {
		return left.root == nil && right.root == nil
	}
	return equalFactNodes(left.root, right.root, left.height)
}

func equalFactNodes(left, right *factNode, height uint8) bool {
	if left == right {
		return true
	}
	if left == nil || right == nil {
		return false
	}
	if height == 0 {
		return equalFactPages(left.page, right.page)
	}
	for i := range left.children {
		if !equalFactNodes(left.children[i], right.children[i], height-1) {
			return false
		}
	}
	return true
}

// WidenFactState applies the default widening immediately. Flow loops may
// instead delay an expansion independently for each node and name.
func WidenFactState(interner *FactInterner, previous, candidate FactState) FactState {
	return WidenFactStateWith(interner, previous, candidate, nil)
}

type IntervalWidening func(string, flowvalue.Value, flowvalue.Value) flowvalue.Value

func WidenFactStateWith(interner *FactInterner, previous, candidate FactState, widen IntervalWidening) FactState {
	if previous.root == nil || candidate.root == nil || previous.root == candidate.root {
		return candidate
	}
	height := max(previous.height, candidate.height)
	root, _ := interner.widenNodes(alignFactRoot(previous.root, previous.height, height), alignFactRoot(candidate.root, candidate.height, height), height, 0, widen)
	out := FactState{root: root, height: height}
	out.compact()
	return out
}

// Provenance often changes for an entire loop body while the bounds do not.
// Only cache comparisons with no expansion: a delayed expansion must advance
// its counter on every visit, even if the input trees are identical.
func (i *FactInterner) widenNodes(previous, candidate *factNode, height uint8, base uint64, widen IntervalWidening) (*factNode, bool) {
	if previous == nil || candidate == nil || previous == candidate {
		return candidate, false
	}
	pos := treePosition{base, height}
	if pair := i.stable[pos]; pair.previous == previous && pair.candidate == candidate {
		return candidate, false
	}
	var next *factNode
	expanded := false
	if height == 0 {
		a, b := previous.page, candidate.page
		for present := a.present & b.present; present != 0; present &= present - 1 {
			slot := bits.TrailingZeros32(present)
			old, value := a.values[slot], b.values[slot]
			if old.Kind != flowvalue.IntervalValue || value.Kind != flowvalue.IntervalValue || value.Min >= old.Min && value.Max <= old.Max {
				continue
			}
			id := base*FactPageSize + uint64(slot)
			if id == 0 || id >= uint64(len(i.Names)) {
				continue
			}
			expanded = true
			var widened flowvalue.Value
			if widen != nil {
				widened = widen(i.Names[id], old, value)
			} else {
				widened = flowvalue.WidenAbstractValue(old, value)
			}
			if widened != value {
				if next == nil {
					next = &factNode{page: cloneFactPage(b)}
				}
				next.page.values[slot] = widened
			}
		}
	} else {
		shift := uint(5 * (height - 1))
		for slot, child := range candidate.children {
			if child == nil || previous.children[slot] == nil || child == previous.children[slot] {
				continue
			}
			result, wider := i.widenNodes(previous.children[slot], child, height-1, base+(uint64(slot)<<shift), widen)
			expanded = expanded || wider
			if result != child {
				if next == nil {
					copy := *candidate
					next = &copy
				}
				next.children[slot] = result
			}
		}
	}
	if !expanded {
		if i.stable == nil {
			i.stable = make(map[treePosition]factPair)
		}
		i.stable[pos] = factPair{previous, candidate}
	}
	if next != nil {
		return next, expanded
	}
	return candidate, expanded
}

func joinFactPages(interner *FactInterner, pageIndex int, left, right *factPage) *factPage {
	present := left.present & right.present
	if present == 0 {
		return nil
	}
	out := &factPage{}
	for slot := range FactPageSize {
		if present&(uint32(1)<<slot) == 0 {
			continue
		}
		leftValue, rightValue := left.values[slot], right.values[slot]
		id := FactID(pageIndex*FactPageSize + slot)
		if interner.Name(id) == flowvalue.AbstractFactsKey {
			if leftValue.Metadata != nil && leftValue.Metadata == rightValue.Metadata {
				leftValue.Min = min(leftValue.Min, rightValue.Min)
				out.values[slot] = leftValue
				out.present |= uint32(1) << slot
			}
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
	for slot := range FactPageSize {
		if left.present&(uint32(1)<<slot) != 0 && left.values[slot] != right.values[slot] {
			return false
		}
	}
	return true
}

func factPosition(id FactID) (int, uint) {
	return int(id) / FactPageSize, uint(id) % FactPageSize
}

func cloneFactPage(page *factPage) *factPage {
	if page == nil {
		return &factPage{}
	}
	next := *page
	return &next
}
