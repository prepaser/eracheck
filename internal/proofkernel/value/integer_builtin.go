package value

import "math"

// IntegerBuiltinRange returns a range for successful calls with numeric inputs.
func IntegerBuiltinRange(name string, args []Value) (Value, bool) {
	for _, arg := range args {
		if !arg.Known() || arg.Min > arg.Max {
			return Unknown(), false
		}
	}
	switch name {
	case "ABS":
		if len(args) != 1 || args[0].Min == MinInt() {
			return Unknown(), false
		}
		lo, hi := args[0].Min, args[0].Max
		if lo >= 0 {
			return args[0], true
		}
		if hi <= 0 {
			return Interval(-hi, -lo), true
		}
		return Interval(0, max(-lo, hi)), true
	case "SIGN":
		if len(args) != 1 {
			return Unknown(), false
		}
		sign := func(n int) int { return boolean(n > 0) - boolean(n < 0) }
		return Interval(sign(args[0].Min), sign(args[0].Max)), true
	case "LIMIT":
		if len(args) != 3 || !args[1].Constant() || !args[2].Constant() || args[1].Min > args[2].Min {
			return Unknown(), false
		}
		clamp := func(n int) int { return max(args[1].Min, min(n, args[2].Min)) }
		return Interval(clamp(args[0].Min), clamp(args[0].Max)), true
	case "MAX", "MIN":
		if len(args) == 0 {
			return Unknown(), false
		}
		lo, hi := args[0].Min, args[0].Max
		for _, arg := range args[1:] {
			if name == "MAX" {
				lo, hi = max(lo, arg.Min), max(hi, arg.Max)
			} else {
				lo, hi = min(lo, arg.Min), min(hi, arg.Max)
			}
		}
		return Interval(lo, hi), true
	case "RAND":
		if len(args) == 1 && args[0].Max > 0 {
			return Interval(0, args[0].Max-1), true
		}
		if len(args) == 2 && args[1].Max > args[0].Min {
			if _, ok := CheckedSub(args[1].Max, args[0].Min); !ok {
				return Unknown(), false
			}
			return Interval(args[0].Min, args[1].Max-1), true
		}
	}
	return Unknown(), false
}

func IntegerBuiltin(name string, values []int) (int, bool) {
	switch name {
	case "ABS":
		return integerAbs(values)
	case "SIGN":
		return integerSign(values)
	case "MAX", "MIN":
		return integerMinMax(name, values)
	case "LIMIT":
		if len(values) == 3 {
			if values[0] < values[1] {
				return values[1], true
			}
			if values[0] > values[2] {
				return values[2], true
			}
			return values[0], true
		}
	case "GETBIT":
		if len(values) == 2 && values[1] >= 0 && values[1] <= 63 {
			return values[0] >> values[1] & 1, true
		}
	case "INRANGE":
		if len(values) == 3 {
			return boolean(values[0] >= values[1] && values[0] <= values[2]), true
		}
	case "SQRT":
		if len(values) == 1 && values[0] >= 0 {
			return int(math.Sqrt(float64(values[0]))), true
		}
	case "POWER":
		return exactPower(values)
	}
	return 0, false
}

// POWER converts through a double. Only fold powers with an exact integer result or a known truncation.
func exactPower(values []int) (int, bool) {
	if len(values) != 2 {
		return 0, false
	}
	base, exponent := values[0], values[1]
	switch {
	case exponent == 0:
		return 1, true
	case base == 0:
		if exponent > 0 {
			return 0, true
		}
		return 0, false
	case base == 1:
		return 1, true
	case base == -1:
		if int64(exponent) < -(1<<53) || int64(exponent) > 1<<53 {
			return 0, false
		}
		if exponent&1 == 0 {
			return 1, true
		}
		return -1, true
	case exponent < 0:
		return 0, true
	case exponent > 53:
		return 0, false
	}
	result := 1
	for range exponent {
		var ok bool
		result, ok = CheckedMul(result, base)
		if !ok || int64(result) < -(1<<53) || int64(result) > 1<<53 {
			return 0, false
		}
	}
	return result, true
}

func integerAbs(values []int) (int, bool) {
	if len(values) != 1 || values[0] == MinInt() {
		return 0, false
	}
	return max(values[0], -values[0]), true
}

func integerSign(values []int) (int, bool) {
	if len(values) != 1 {
		return 0, false
	}
	return boolean(values[0] > 0) - boolean(values[0] < 0), true
}

func integerMinMax(name string, values []int) (int, bool) {
	if len(values) == 0 {
		return 0, false
	}
	result := values[0]
	for _, value := range values[1:] {
		if name == "MAX" {
			result = max(result, value)
		} else {
			result = min(result, value)
		}
	}
	return result, true
}
