package ir

import "github.com/prepaser/eracheck/internal/model"

type Expr interface {
	Eval(map[string]int) (int, bool)
}
type IntExpr int
type NameExpr string
type StringExpr string
type UnaryExpr struct {
	Op string `json:"-"`
	X  Expr   `json:"-"`
}
type BinaryExpr struct {
	Op    string `json:"-"`
	Left  Expr   `json:"-"`
	Right Expr   `json:"-"`
}
type ConditionalExpr struct {
	Condition Expr `json:"-"`
	WhenTrue  Expr `json:"-"`
	WhenFalse Expr `json:"-"`
}
type CallExpr struct {
	Name string `json:"-"`
	Args []Expr `json:"-"`
}
type ArrayExpr struct {
	Name    string `json:"-"`
	Indices []Expr `json:"-"`
}

func (x IntExpr) Eval(map[string]int) (int, bool)    { return int(x), true }
func (x StringExpr) Eval(map[string]int) (int, bool) { return 0, false }
func (x NameExpr) Eval(consts map[string]int) (int, bool) {
	v, ok := consts[Key(string(x))]
	return v, ok
}
func (x UnaryExpr) Eval(consts map[string]int) (int, bool) {
	v, ok := x.X.Eval(consts)
	if !ok {
		return 0, false
	}
	switch x.Op {
	case "+":
		return v, true
	case "-":
		if v == IntMin() {
			return 0, false
		}
		return -v, true
	case "!":
		return BoolInt(v == 0), true
	case "~":
		return ^v, true
	}
	return 0, false
}
func (x BinaryExpr) Eval(consts map[string]int) (int, bool) {
	arena, id := CompactExpression(x)
	return EvalConstID(arena, id, consts)
}

func (x ConditionalExpr) Eval(consts map[string]int) (int, bool) {
	condition, ok := x.Condition.Eval(consts)
	if !ok {
		return 0, false
	}
	if condition != 0 {
		return x.WhenTrue.Eval(consts)
	}
	return x.WhenFalse.Eval(consts)
}
func (x CallExpr) Eval(consts map[string]int) (int, bool) {
	values := make([]int, len(x.Args))
	for i, arg := range x.Args {
		value, ok := arg.Eval(consts)
		if !ok {
			return 0, false
		}
		values[i] = value
	}
	return EvalConstBuiltinCall(x.Name, values)
}

func (x ArrayExpr) Eval(map[string]int) (int, bool) { return 0, false }

func (a *Arena) Intern(x Expr) model.ExprID {
	if x == nil {
		return 0
	}
	switch x := x.(type) {
	case compactExpr:
		if x.arena == a {
			return x.id
		}
		node := x.arena.NodeAt(x.id)
		if node.Kind == model.ExprString {
			value := a.InternSymbol(x.arena.SymbolValue(node.Symbol()))
			var source model.SymbolID
			if node.FormattedSource() != 0 {
				source = a.InternSymbol(x.arena.SymbolValue(node.FormattedSource()))
			}
			if remapped, ok := node.WithStringSymbols(value, source); ok {
				return a.Add(remapped)
			}
			return 0
		}
		return a.Intern(x.arena.Expand(x.id))
	case IntExpr:
		return a.Add(model.ExprNode{Kind: model.ExprInteger, Data: uint64(int64(x))})
	case NameExpr:
		return a.Add(model.ExprNode{Kind: model.ExprName, Data: uint64(a.InternSymbol(string(x)))})
	case StringExpr:
		return a.Add(model.ExprNode{Kind: model.ExprString, Data: uint64(a.InternSymbol(string(x)))})
	case UnaryExpr:
		return a.Add(model.ExprNode{
			Kind: model.ExprUnary, Data: uint64(a.InternSymbol(x.Op)), Left: a.Intern(x.X),
		})
	case BinaryExpr:
		return a.Add(model.ExprNode{
			Kind: model.ExprBinary, Data: uint64(a.InternSymbol(x.Op)),
			Left: a.Intern(x.Left), Right: a.Intern(x.Right),
		})
	case ConditionalExpr:
		return a.Add(model.ExprNode{
			Kind: model.ExprConditional, Left: a.Intern(x.Condition),
			Right: a.Intern(x.WhenTrue), Third: a.Intern(x.WhenFalse),
		})
	case CallExpr:
		return a.AddList(model.ExprCall, x.Name, x.Args)
	case ArrayExpr:
		return a.AddList(model.ExprArray, x.Name, x.Indices)
	default:
		return 0
	}
}

func (a *Arena) AddList(kind model.ExprKind, name string, values []Expr) model.ExprID {
	if len(values) > int(^uint16(0)) {
		return 0
	}
	ids := make([]model.ExprID, len(values))
	for i, value := range values {
		ids[i] = a.Intern(value)
	}
	start, count := a.Store.AddArgs(ids)
	return a.Add(model.ExprNode{
		Kind: kind, Data: uint64(a.InternSymbol(name)),
		Left: model.ExprID(start), Count: uint16(count),
	})
}

func (a *Arena) Expression(id model.ExprID) Expr {
	if !a.Contains(id) {
		return nil
	}
	return compactExpr{arena: a, id: id}
}

func (a *Arena) Materialize(id model.ExprID) Expr {
	if !a.Contains(id) {
		return nil
	}
	node := a.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger:
		return IntExpr(node.Integer())
	case model.ExprName:
		return NameExpr(a.SymbolValue(node.Symbol()))
	case model.ExprString:
		return StringExpr(a.SymbolValue(node.Symbol()))
	case model.ExprUnary:
		return UnaryExpr{Op: a.SymbolValue(node.Symbol()), X: a.Materialize(node.Left)}
	case model.ExprBinary:
		return BinaryExpr{
			Op: a.SymbolValue(node.Symbol()), Left: a.Materialize(node.Left), Right: a.Materialize(node.Right),
		}
	case model.ExprConditional:
		return ConditionalExpr{
			Condition: a.Materialize(node.Left),
			WhenTrue:  a.Materialize(node.Right),
			WhenFalse: a.Materialize(node.Third),
		}
	case model.ExprCall:
		return CallExpr{Name: a.SymbolValue(node.Symbol()), Args: a.MaterializeList(node)}
	case model.ExprArray:
		return ArrayExpr{Name: a.SymbolValue(node.Symbol()), Indices: a.MaterializeList(node)}
	default:
		return nil
	}
}

func (a *Arena) MaterializeList(node model.ExprNode) []Expr {
	values := make([]Expr, node.Count)
	for i := range values {
		values[i] = a.Materialize(a.ArgumentAt(int(node.Left) + i))
	}
	return values
}

func (a *Arena) Expand(id model.ExprID) Expr {
	if !a.Contains(id) {
		return nil
	}
	node := a.NodeAt(id)
	child := func(id model.ExprID) Expr { return a.Expression(id) }
	switch node.Kind {
	case model.ExprInteger:
		return IntExpr(node.Integer())
	case model.ExprName:
		return NameExpr(a.SymbolValue(node.Symbol()))
	case model.ExprString:
		return StringExpr(a.SymbolValue(node.Symbol()))
	case model.ExprUnary:
		return UnaryExpr{Op: a.SymbolValue(node.Symbol()), X: child(node.Left)}
	case model.ExprBinary:
		return BinaryExpr{
			Op: a.SymbolValue(node.Symbol()), Left: child(node.Left), Right: child(node.Right),
		}
	case model.ExprConditional:
		return ConditionalExpr{
			Condition: child(node.Left), WhenTrue: child(node.Right), WhenFalse: child(node.Third),
		}
	case model.ExprCall:
		return CallExpr{Name: a.SymbolValue(node.Symbol()), Args: a.ExpandList(node)}
	case model.ExprArray:
		return ArrayExpr{Name: a.SymbolValue(node.Symbol()), Indices: a.ExpandList(node)}
	default:
		return nil
	}
}

func (a *Arena) ExpandList(node model.ExprNode) []Expr {
	values := make([]Expr, node.Count)
	for i := range values {
		values[i] = a.Expression(a.ArgumentAt(int(node.Left) + i))
	}
	return values
}

type compactExpr struct {
	arena *Arena
	id    model.ExprID
}

func (x compactExpr) Eval(constants map[string]int) (int, bool) {
	return EvalConstID(x.arena, x.id, constants)
}

func (o OperandIR) Expr() Expr {
	if !o.Parsed || o.Arena == nil {
		return nil
	}
	return o.Arena.Expression(o.Expression)
}

func CompactExpression(x Expr) (*Arena, model.ExprID) {
	if x == nil {
		return nil, 0
	}
	if compact, ok := x.(compactExpr); ok {
		return compact.arena, compact.id
	}
	arena := NewExprArena()
	return arena, arena.Intern(x)
}
