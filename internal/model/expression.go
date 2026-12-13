package model

type ExprKind uint8

const (
	ExprInvalid ExprKind = iota
	ExprInteger
	ExprName
	ExprString
	ExprUnary
	ExprBinary
	ExprConditional
	ExprCall
	ExprArray
)

type ExprNode struct {
	Data               uint64
	Left, Right, Third ExprID
	Count              uint16
	Kind               ExprKind
	Flags              uint8
}

const exprGrouped = 1

func (n ExprNode) Grouped() bool { return n.Flags&exprGrouped != 0 }

const (
	exprFormattedMask        uint64 = 1 << 63
	exprFormattedDynamicMask uint64 = 1 << 62
	exprFormattedSourceMask  uint64 = (1 << 30) - 1
)

func (n ExprNode) Integer() int { return int(int64(n.Data)) }
func (n ExprNode) Symbol() SymbolID {
	return SymbolID(uint32(n.Data))
}
func (n ExprNode) Child() ExprID       { return n.Left }
func (n ExprNode) Children() [3]ExprID { return [3]ExprID{n.Left, n.Right, n.Third} }
func (n ExprNode) Formatted() bool     { return n.Kind == ExprString && n.Data&exprFormattedMask != 0 }
func (n ExprNode) FormattedDynamic() bool {
	return n.Kind == ExprString && n.Data&exprFormattedDynamicMask != 0
}
func (n ExprNode) FormattedSource() SymbolID {
	if !n.Formatted() {
		return 0
	}
	return SymbolID((n.Data >> 32) & exprFormattedSourceMask)
}

func (n ExprNode) WithStringSymbols(value, source SymbolID) (ExprNode, bool) {
	if n.Kind != ExprString || uint64(source) > exprFormattedSourceMask || source != 0 && !n.Formatted() {
		return ExprNode{}, false
	}
	n.Data = uint64(value) | uint64(source)<<32 | n.Data&(exprFormattedMask|exprFormattedDynamicMask)
	return n, true
}

type ExprMark struct {
	nodes, args, symbols int
}

type ExprStore struct {
	nodes                            []ExprNode
	args                             []ExprID
	symbols                          Symbols
	baseNodes, baseArgs, baseSymbols int
}

func NewExprStore() ExprStore {
	return ExprStore{nodes: []ExprNode{{}}, symbols: NewSymbols()}
}

func NewExprStoreCapacity(nodes int) ExprStore {
	if nodes < 1 {
		nodes = 1
	}
	return ExprStore{nodes: make([]ExprNode, 1, nodes), symbols: NewSymbols()}
}

func (s *ExprStore) Mark() ExprMark {
	return ExprMark{nodes: len(s.nodes), args: len(s.args), symbols: s.symbols.Len()}
}

func (s *ExprStore) Rollback(mark ExprMark) {
	if mark.nodes < max(1, s.baseNodes) || mark.nodes > len(s.nodes) || mark.args < s.baseArgs || mark.args > len(s.args) || mark.symbols < max(1, s.baseSymbols) {
		return
	}
	clear(s.nodes[mark.nodes:])
	s.nodes = s.nodes[:mark.nodes]
	clear(s.args[mark.args:])
	s.args = s.args[:mark.args]
	s.symbols.Truncate(mark.symbols)
}

func (s *ExprStore) Reset() {
	if len(s.nodes) == 0 {
		s.nodes = append(s.nodes, ExprNode{})
	} else {
		clear(s.nodes[max(1, s.baseNodes):])
	}
	s.nodes = s.nodes[:max(1, s.baseNodes)]
	clear(s.args[s.baseArgs:])
	s.args = s.args[:s.baseArgs]
	s.symbols.Truncate(max(1, s.baseSymbols))
}

func (s *ExprStore) Intern(value string) SymbolID { return s.symbols.Intern(value) }

func (s *ExprStore) Add(node ExprNode) ExprID {
	s.nodes = append(s.nodes, node)
	return ExprID(len(s.nodes) - 1)
}

func (s *ExprStore) AddArgs(values []ExprID) (uint32, uint32) {
	start := uint32(len(s.args))
	s.args = append(s.args, values...)
	return start, uint32(len(values))
}

func (s *ExprStore) Node(id ExprID) (ExprNode, bool) {
	if id == 0 || int(id) >= len(s.nodes) {
		return ExprNode{}, false
	}
	return s.nodes[id], true
}

func (s *ExprStore) Expr(id ExprID) (ExprNode, bool) { return s.Node(id) }
func (s *ExprStore) ExprArgs(node ExprNode) []ExprID { return s.Args(node) }

func (s *ExprStore) Args(node ExprNode) []ExprID {
	end := uint64(node.Left) + uint64(node.Count)
	if end > uint64(len(s.args)) {
		return nil
	}
	return s.args[node.Left:uint32(end)]
}

func (s *ExprStore) Arg(index int) ExprID {
	if index < 0 || index >= len(s.args) {
		return 0
	}
	return s.args[index]
}

func (s *ExprStore) ArgSpan(start, count uint32) []ExprID {
	end := uint64(start) + uint64(count)
	if end > uint64(len(s.args)) {
		return nil
	}
	return s.args[start:uint32(end)]
}

func (s *ExprStore) Symbol(id SymbolID) string { return s.symbols.Value(id) }
func (s *ExprStore) NodeCount() int            { return len(s.nodes) }
func (s *ExprStore) ArgCount() int             { return len(s.args) }
func (s *ExprStore) SymbolCount() int          { return s.symbols.Len() }
