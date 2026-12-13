package eval

import "math/big"

const (
	independentMinInt64 int64 = -1 << 63
	independentMaxInt64 int64 = 1<<63 - 1
)

var (
	independentMaxBig    = big.NewInt(independentMaxInt64)
	independentModuloBig = new(big.Int).Lsh(big.NewInt(1), 64)
)

func independentRuntimeIntBinary(op string, left, right int) (int, bool) {
	l := big.NewInt(int64(left))
	r := big.NewInt(int64(right))

	switch op {
	case "+":
		return independentWrappedResult(new(big.Int).Add(l, r))
	case "-":
		return independentWrappedResult(new(big.Int).Sub(l, r))
	case "*":
		return independentWrappedResult(new(big.Int).Mul(l, r))
	case "/", "%":
		if right == 0 || int64(left) == independentMinInt64 && right == -1 {
			return 0, false
		}
		result := new(big.Int)
		if op == "/" {
			result.Quo(l, r)
		} else {
			result.Rem(l, r)
		}
		return independentWrappedResult(result)
	case "<<":
		return independentWrappedResult(new(big.Int).Lsh(l, uint(uint64(right)&63)))
	case ">>":
		return independentWrappedResult(new(big.Int).Rsh(l, uint(uint64(right)&63)))
	case "&":
		return int(l.Int64() & r.Int64()), true
	case "^":
		return int(l.Int64() ^ r.Int64()), true
	case "|":
		return int(l.Int64() | r.Int64()), true
	case "==":
		return independentBool(left == right), true
	case "!=", "<>":
		return independentBool(left != right), true
	case "<":
		return independentBool(left < right), true
	case "<=":
		return independentBool(left <= right), true
	case ">":
		return independentBool(left > right), true
	case ">=":
		return independentBool(left >= right), true
	case "&&":
		return independentBool(left != 0 && right != 0), true
	case "||":
		return independentBool(left != 0 || right != 0), true
	case "^^":
		return independentBool((left != 0) != (right != 0)), true
	case "!&":
		return independentBool(left == 0 || right == 0), true
	case "!|":
		return independentBool(left == 0 && right == 0), true
	}
	return 0, false
}

func independentWrappedResult(value *big.Int) (int, bool) {
	value = new(big.Int).Mod(new(big.Int).Add(value, independentModuloBig), independentModuloBig)
	if value.Cmp(independentMaxBig) > 0 {
		value.Sub(value, independentModuloBig)
	}
	return int(value.Int64()), true
}

func independentBool(value bool) int {
	if value {
		return 1
	}
	return 0
}
