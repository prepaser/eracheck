package ir

import (
	"sync"

	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type Arena struct {
	Store            *model.ExprStore `json:"-"`
	reader           model.IRReader
	modelBacked      bool
	sources          []string
	NamePolicy       pkpolicy.NamePolicy   `json:"-"`
	ConstantBindings *ConstantCallBindings `json:"-"`
}

var expressionScratchPool = sync.Pool{
	New: func() any { return NewExprArena() },
}

func AcquireExpressionScratch() *Arena {
	arena := expressionScratchPool.Get().(*Arena)
	arena.Reset()
	return arena
}

func ReleaseExpressionScratch(arena *Arena) {
	arena.Reset()
	expressionScratchPool.Put(arena)
}

func NewExprArena() *Arena {
	store := model.NewExprStore()
	return &Arena{Store: &store}
}

func NewModelExprArena(reader model.IRReader, policies ...pkpolicy.NamePolicy) *Arena {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	return &Arena{reader: reader, modelBacked: true, NamePolicy: policy}
}

func (a *Arena) ArenaPolicy() pkpolicy.NamePolicy {
	if a == nil {
		return pkpolicy.NamePolicy{}
	}
	return a.NamePolicy
}

func (a *Arena) ConstantResolver() ConstantCallResolver {
	if a == nil {
		return nil
	}
	if a.ConstantBindings == nil {
		return nil
	}
	return a.ConstantBindings
}

func (a *Arena) Reset() {
	if a == nil {
		return
	}
	if a.modelBacked {
		return
	}
	a.NamePolicy = pkpolicy.NamePolicy{}
	a.ConstantBindings = nil
	a.Store.Reset()
	clear(a.sources)
	a.sources = a.sources[:0]
}

func (a *Arena) Add(node model.ExprNode) model.ExprID {
	if a == nil || a.modelBacked || a.Store == nil {
		return 0
	}
	return a.Store.Add(node)
}

func (a *Arena) Contains(id model.ExprID) bool {
	if a == nil {
		return false
	}
	if a.modelBacked {
		_, ok := a.reader.Expr(id)
		return ok
	}
	if a.Store == nil {
		return false
	}
	_, ok := a.Store.Node(id)
	return ok
}

func (a *Arena) NodeAt(id model.ExprID) model.ExprNode {
	if a != nil && a.modelBacked {
		node, _ := a.reader.Expr(id)
		return node
	}
	if a == nil || a.Store == nil {
		return model.ExprNode{}
	}
	node, _ := a.Store.Node(id)
	return node
}

func (a *Arena) ArgumentAt(index int) model.ExprID {
	if a != nil && a.modelBacked {
		return a.reader.ExprArg(index)
	}
	if a == nil || a.Store == nil {
		return 0
	}
	return a.Store.Arg(index)
}

func (a *Arena) ArgSpan(start model.ExprID, count uint16) []model.ExprID {
	if a != nil && a.modelBacked {
		return a.reader.ExprArgSpan(uint32(start), uint32(count))
	}
	if a == nil || a.Store == nil {
		return nil
	}
	return a.Store.ArgSpan(uint32(start), uint32(count))
}

func (a *Arena) NodeCount() int {
	if a == nil {
		return 0
	}
	if a.modelBacked {
		return a.reader.ExprNodeCount()
	}
	if a.Store == nil {
		return 0
	}
	return a.Store.NodeCount()
}
func (a *Arena) ArgCount() int {
	if a == nil {
		return 0
	}
	if a.modelBacked {
		return a.reader.ExprArgCount()
	}
	if a.Store == nil {
		return 0
	}
	return a.Store.ArgCount()
}
func (a *Arena) SymbolCount() int {
	if a == nil {
		return 0
	}
	if a.modelBacked {
		return a.reader.SymbolCount()
	}
	if a.Store == nil {
		return 0
	}
	return a.Store.SymbolCount()
}
func (a *Arena) InternSymbol(value string) model.SymbolID {
	if a == nil || a.modelBacked || a.Store == nil {
		return 0
	}
	return a.Store.Intern(value)
}
func (a *Arena) SymbolValue(id model.SymbolID) string {
	if a != nil && a.modelBacked {
		return a.reader.Symbol(id)
	}
	if a == nil || a.Store == nil {
		return ""
	}
	return a.Store.Symbol(id)
}

func (a *Arena) Valid(id model.ExprID) bool          { return a.Contains(id) }
func (a *Arena) Node(id model.ExprID) model.ExprNode { return a.NodeAt(id) }
func (a *Arena) ArgAt(index int) model.ExprID        { return a.ArgumentAt(index) }
func (a *Arena) Symbol(id model.SymbolID) string     { return a.SymbolValue(id) }

func (a *Arena) AddSource(source string) uint32 {
	if source == "" {
		return 0
	}
	a.sources = append(a.sources, source)
	return uint32(len(a.sources))
}

func (a *Arena) Source(id uint32) string {
	if a == nil || id == 0 || int(id) > len(a.sources) {
		return ""
	}
	return a.sources[id-1]
}

func ParseExprInto(arena *Arena, source string) (model.ExprID, bool) {
	if arena == nil || arena.modelBacked || arena.Store == nil {
		return 0, false
	}
	return model.ParseExpression(arena.Store, source)
}

func ParseScratchExpr(source string) (Arena, model.ExprID, bool) {
	store := model.NewExprStore()
	arena := Arena{Store: &store}
	id, ok := ParseExprInto(&arena, source)
	return arena, id, ok
}

func EvalConstID(arena *Arena, id model.ExprID, constants map[string]int) (int, bool) {
	result := EvalConstantResultID(arena, id, constants)
	return result.Value, result.State == ConstKnown
}
