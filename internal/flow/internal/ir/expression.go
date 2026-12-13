package ir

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

func EvalBinary(op string, left, right int) (int, bool) {
	return EvalIntBinary(op, left, right)
}

func IntMax() int                            { return MaxInt() }
func IntMin() int                            { return MinInt() }
func AddChecked(left, right int) (int, bool) { return CheckedAdd(left, right) }
func SubChecked(left, right int) (int, bool) { return CheckedSub(left, right) }
func MulChecked(left, right int) (int, bool) { return CheckedMul(left, right) }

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
	return evalConstBuiltinCall(x.Name, values)
}

func evalConstBuiltinCall(name string, values []int) (int, bool) {
	return EvalConstBuiltinCall(name, values)
}

func (x ArrayExpr) Eval(map[string]int) (int, bool) { return 0, false }

func BoolInt(v bool) int {
	return BoolValue(v)
}

func EvalConstExpr(source string, consts map[string]int) (int, bool) {
	arena, id, ok := ParseScratchExpr(source)
	if !ok {
		return 0, false
	}
	return EvalConstID(&arena, id, consts)
}
