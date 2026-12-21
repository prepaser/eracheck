// Package syntax parses the compact expression language used by source-bound
// proof inputs. It owns the expression arena and exposes immutable references
// to callers; verification of those expressions belongs to higher layers.
package syntax

import (
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type ID uint32

type Kind uint8

const (
	Invalid Kind = iota
	Integer
	String
	Identifier
	Array
	Unary
	Binary
	Conditional
	Call
)

type Node struct {
	Kind               Kind
	Symbol             uint32
	Value              int
	Left, Right, Third ID
	First              uint32
	Count              uint16
}

type Mark struct {
	count uint32
	args  int
}

type Arena struct {
	pages     [][]Node
	args      []ID
	symbols   []string
	symbolIDs map[string]uint32
	count     uint32
	policy    policy.NamePolicy
}

const (
	MaxExpressionDepth     = 1024
	MaxExpressionListCount = int(^uint16(0))
	pageBits               = 6
	pageSize               = 1 << pageBits
	pageMask               = pageSize - 1
	firstPageSize          = 8
)

func NewArena() *Arena { return &Arena{} }

func (a *Arena) Len() uint32 {
	if a.count == 0 {
		return 0
	}
	return a.count - 1
}

func (a *Arena) NodeCount() uint32 { return a.count }
func (a *Arena) PageCount() int    { return len(a.pages) }
func (a *Arena) ArgCount() int     { return len(a.args) }

func (a *Arena) Ref(id ID) Ref { return Ref{arena: a, id: id} }

func (a *Arena) Intern(symbol string) uint32 { return a.intern(symbol) }

func (a *Arena) AddArgs(args []ID) (uint32, uint16) { return a.addArgs(args) }

func (a *Arena) Add(node Node) ID { return a.add(node) }

func (a *Arena) Reset() {
	a.policy = policy.DefaultNamePolicy()
	if len(a.pages) == 0 {
		a.count = 0
	} else {
		a.count = 1
	}
	a.args = a.args[:0]
	if a.symbolIDs == nil {
		a.symbols = a.symbols[:0]
		return
	}
	clear(a.symbolIDs)
	if len(a.symbols) == 0 {
		a.symbols = append(a.symbols, "")
	} else {
		clear(a.symbols[1:])
		a.symbols = a.symbols[:1]
		a.symbols[0] = ""
	}
}

func (a *Arena) Mark() Mark { return Mark{count: a.count, args: len(a.args)} }

func (a *Arena) SetPolicy(names policy.NamePolicy) { a.policy = names }
func (a *Arena) Policy() policy.NamePolicy         { return a.policy }

func (a *Arena) Rewind(mark Mark) {
	if mark.count == 0 && len(a.pages) > 0 {
		mark.count = 1
	}
	if mark.count < a.count {
		first := mark.count
		if first == 0 {
			first = 1
		}
		for id := first; id < a.count; id++ {
			a.pages[id>>pageBits][id&pageMask] = Node{}
		}
		a.count = mark.count
	}
	if mark.args < len(a.args) {
		clear(a.args[mark.args:])
		a.args = a.args[:mark.args]
	}
}

func (a *Arena) init() {
	if a.count == 0 {
		a.pages = append(a.pages, make([]Node, firstPageSize))
		a.count = 1
	}
}

func (a *Arena) add(node Node) ID {
	a.init()
	if page := int(a.count >> pageBits); page >= len(a.pages) {
		a.pages = append(a.pages, make([]Node, pageSize))
	}
	if a.count == firstPageSize && len(a.pages[0]) == firstPageSize {
		page := make([]Node, pageSize)
		copy(page, a.pages[0])
		a.pages[0] = page
	}
	id := a.count
	a.pages[id>>pageBits][id&pageMask] = node
	a.count++
	return ID(id)
}

func (a *Arena) addArgs(args []ID) (uint32, uint16) {
	if len(args) > MaxExpressionListCount {
		return 0, 0
	}
	first := uint32(len(a.args))
	a.args = append(a.args, args...)
	return first, uint16(len(args))
}

func (a *Arena) intern(symbol string) uint32 {
	if symbol == "" {
		return 0
	}
	if id, ok := a.symbolIDs[symbol]; ok {
		return id
	}
	if a.symbolIDs == nil {
		a.symbolIDs = make(map[string]uint32)
		a.symbols = append(a.symbols, "")
	}
	id := uint32(len(a.symbols))
	a.symbols = append(a.symbols, symbol)
	a.symbolIDs[symbol] = id
	return id
}

func (a *Arena) internName(namespace policy.NameNamespace, symbol string) uint32 {
	if normalized, ok := a.policy.Normalize(namespace, symbol); ok {
		symbol = normalized
	}
	return a.intern(symbol)
}

func (a *Arena) symbol(id uint32) string {
	if id == 0 || int(id) >= len(a.symbols) {
		return ""
	}
	return a.symbols[id]
}

func (a *Arena) node(id ID) Node {
	if id == 0 || uint32(id) >= a.count {
		return Node{}
	}
	value := uint32(id)
	return a.pages[value>>pageBits][value&pageMask]
}

func (r Ref) child(id ID) Ref { return Ref{arena: r.arena, id: id} }

type Ref struct {
	arena *Arena
	id    ID
}

func (r Ref) Valid() bool { return r.arena != nil && r.id != 0 && uint32(r.id) < r.arena.count }
func (r Ref) ID() ID      { return r.id }
func (r Ref) Policy() policy.NamePolicy {
	if r.arena == nil {
		return policy.DefaultNamePolicy()
	}
	return r.arena.Policy().Effective()
}
func (r Ref) Node() Node {
	if !r.Valid() {
		return Node{}
	}
	return r.arena.node(r.id)
}
func (r Ref) Arena() *Arena { return r.arena }

func (r Ref) Kind() Kind { return r.Node().Kind }
func (r Ref) Value() int { return r.Node().Value }
func (r Ref) Symbol() string {
	if !r.Valid() {
		return ""
	}
	return r.arena.symbol(r.Node().Symbol)
}
func (r Ref) Child(id ID) Ref { return r.child(id) }
func (r Ref) Arg(index int) Ref {
	node := r.Node()
	if index < 0 || index >= int(node.Count) {
		return Ref{}
	}
	return r.child(r.arena.args[int(node.First)+index])
}

func (r Ref) Args() []Ref {
	node := r.Node()
	if !r.Valid() || node.Count == 0 || uint64(node.First)+uint64(node.Count) > uint64(len(r.arena.args)) {
		return nil
	}
	args := make([]Ref, node.Count)
	for index := range args {
		args[index] = r.Arg(index)
	}
	return args
}

func Parse(arena *Arena, source string, names policy.NamePolicy, syntax policy.SyntaxPolicy) (Ref, bool) {
	return parse(arena, source, names, syntax, false)
}

func ParseExecution(arena *Arena, source string, names policy.NamePolicy, syntax policy.SyntaxPolicy) (Ref, bool) {
	return parse(arena, source, names, syntax, true)
}

// ParseIn uses an arena's configured names or the default name policy.
func ParseIn(arena *Arena, source string) (Ref, bool) {
	names := policy.DefaultNamePolicy()
	if arena != nil && arena.Policy().Configured {
		names = arena.Policy()
	}
	return Parse(arena, source, names, policy.DefaultSyntaxPolicy())
}

func parse(arena *Arena, source string, names policy.NamePolicy, syntax policy.SyntaxPolicy, allowOmitted bool) (Ref, bool) {
	if arena == nil {
		return Ref{}, false
	}
	arena.policy = names
	mark := arena.Mark()
	arena.init()
	parser := expressionParser{
		arena:        arena,
		tokens:       newTokenCursor(source, syntax),
		base:         arena.count,
		depths:       make([]uint16, 0, 32),
		allowOmitted: allowOmitted,
	}
	id, ok := parser.conditional()
	if !ok || !parser.tokens.done() {
		arena.Rewind(mark)
		return Ref{}, false
	}
	return Ref{arena: arena, id: id}, true
}

func (a *Arena) Parse(source string, syntax policy.SyntaxPolicy) (Ref, bool) {
	return Parse(a, source, a.policy, syntax)
}

func ParseDefault(arena *Arena, source string) (Ref, bool) {
	return Parse(arena, source, policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy())
}

func EvaluateConstant(expression Ref, constants map[string]int, names policy.NamePolicy) (value.Value, ConstantState) {
	return evalConstant(expression, constants, names)
}

type ConstantState uint8

const (
	ConstantUnknown ConstantState = iota
	ConstantKnown
	ConstantFault
)
