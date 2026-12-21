package value

import "testing"

func TestIntegerBuiltinRange(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []Value
		want Value
		ok   bool
	}{
		{"SIGN", []Value{Constant(0)}, Constant(0), true},
		{"SIGN", []Value{Interval(-5, 0)}, Interval(-1, 0), true},
		{"ABS", []Value{Interval(-4, 2)}, Interval(0, 4), true},
		{"ABS", []Value{Constant(MinInt())}, Unknown(), false},
		{"LIMIT", []Value{Interval(-4, 4), Constant(-1), Constant(2)}, Interval(-1, 2), true},
		{"MAX", []Value{Interval(-2, 2), Interval(1, 4)}, Interval(1, 4), true},
		{"MIN", []Value{Interval(-2, 2), Interval(1, 4)}, Interval(-2, 2), true},
		{"MAX", []Value{Constant(0), Constant(0)}, Constant(0), true},
		{"RAND", []Value{Constant(1)}, Constant(0), true},
		{"RAND", []Value{Constant(0), Constant(1)}, Constant(0), true},
		{"RAND", []Value{Interval(-2, 1), Interval(2, 5)}, Interval(-2, 4), true},
		{"RAND", []Value{Constant(0)}, Unknown(), false},
		{"RAND", []Value{Constant(1), Constant(1)}, Unknown(), false},
		{"RAND", []Value{Constant(MinInt()), Constant(MaxInt())}, Unknown(), false},
		{"MIN", []Value{Unknown(), Constant(0)}, Unknown(), false},
	} {
		got, ok := IntegerBuiltinRange(tc.name, tc.args)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s(%v) = %v, %v, want %v, %v", tc.name, tc.args, got, ok, tc.want, tc.ok)
		}
	}
}
