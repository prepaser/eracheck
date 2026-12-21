package ir

func EvalBinary(op string, left, right int) (int, bool) {
	return EvalIntBinary(op, left, right)
}

func IntMax() int                            { return MaxInt() }
func IntMin() int                            { return MinInt() }
func AddChecked(left, right int) (int, bool) { return CheckedAdd(left, right) }
func SubChecked(left, right int) (int, bool) { return CheckedSub(left, right) }
func MulChecked(left, right int) (int, bool) { return CheckedMul(left, right) }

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
