package expr

import "testing"

func TestCallBuiltins(t *testing.T) {
	tests := []struct {
		name   string
		values []int
		want   int
	}{
		{"ABS", []int{-3}, 3}, {"SIGN", []int{-3}, -1}, {"MAX", []int{1, 4, 2}, 4},
		{"MIN", []int{1, -4, 2}, -4}, {"LIMIT", []int{9, 1, 5}, 5},
		{"GETBIT", []int{4, 2}, 1}, {"INRANGE", []int{3, 1, 5}, 1}, {"SQRT", []int{9}, 3},
	}
	for _, test := range []struct {
		values []int
		want   int
	}{
		{[]int{1, 5, 0}, 5}, {[]int{5, 5, 0}, 0}, {[]int{9, 5, 0}, 0},
	} {
		got, ok := Call("LIMIT", test.values)
		if !ok || got != test.want {
			t.Errorf("LIMIT%v = %d/%v, want %d", test.values, got, ok, test.want)
		}
	}
	for _, test := range tests {
		got, ok := Call(test.name, test.values)
		if !ok || got != test.want {
			t.Errorf("%s%v = %d/%v, want %d", test.name, test.values, got, ok, test.want)
		}
	}
	for _, invalid := range []struct {
		name   string
		values []int
	}{{"ABS", []int{MinInteger()}}, {"GETBIT", []int{1, 64}}, {"SQRT", []int{-1}}, {"UNKNOWN", nil}} {
		if _, ok := Call(invalid.name, invalid.values); ok {
			t.Errorf("%s%v unexpectedly evaluated", invalid.name, invalid.values)
		}
	}
}

func TestPowerOnlyPublishesCrossRuntimeExactResults(t *testing.T) {
	tests := []struct {
		name string
		args []int
		want int
		ok   bool
	}{
		{name: "zero exponent", args: []int{2, 0}, want: 1, ok: true},
		{name: "small negative", args: []int{-2, 3}, want: -8, ok: true},
		{name: "rounding boundary", args: []int{-199, 7}},
		{name: "overflow", args: []int{2, 63}},
	}
	for _, test := range tests {
		got, ok := Call("POWER", test.args)
		if ok != test.ok || ok && got != test.want {
			t.Errorf("POWER%v = %d/%v, want %d/%v", test.args, got, ok, test.want, test.ok)
		}
	}
}

func TestBinaryOperators(t *testing.T) {
	tests := []struct {
		op          string
		left, right int
		want        int
	}{
		{"+", 2, 3, 5}, {"-", 2, 3, -1}, {"*", 2, 3, 6}, {"/", 7, 3, 2}, {"%", 7, 3, 1},
		{"<<", 2, 2, 8}, {">>", 8, 2, 2}, {"&", 6, 3, 2}, {"|", 4, 3, 7}, {"^", 6, 3, 5},
		{"==", 2, 2, 1}, {"!=", 2, 3, 1}, {"<>", 2, 3, 1}, {"<", 2, 3, 1}, {"<=", 2, 2, 1},
		{">", 3, 2, 1}, {">=", 3, 3, 1}, {"&&", 1, 2, 1}, {"||", 0, 2, 1}, {"^^", 0, 2, 1},
		{"!&", 0, 2, 1}, {"!|", 0, 0, 1},
	}
	for _, test := range tests {
		got, ok := Binary(test.op, test.left, test.right)
		if !ok || got != test.want {
			t.Errorf("%d %s %d = %d/%v, want %d", test.left, test.op, test.right, got, ok, test.want)
		}
	}
	invalid := []struct {
		op          string
		left, right int
	}{{"+", MaxInteger(), 1}, {"-", MinInteger(), 1}, {"*", MaxInteger(), 2}, {"/", 1, 0}, {"<<", 1, -1}, {">>", 1, -1}}
	for _, test := range invalid {
		if _, ok := Binary(test.op, test.left, test.right); ok {
			t.Errorf("%d %s %d unexpectedly evaluated", test.left, test.op, test.right)
		}
	}
}

func TestEvaluateWithFallback(t *testing.T) {
	constants := map[string]int{"A": 3}
	fallback := map[string]int{"A": 9, "B": 4}
	value, known := EvaluateWithFallback("A + B * 2", constants, fallback, nil, nil)
	if !known || value != 11 {
		t.Fatalf("value = %d, known = %v", value, known)
	}
	if len(constants) != 1 || constants["A"] != 3 || fallback["A"] != 9 {
		t.Fatalf("constants changed: %v, fallback: %v", constants, fallback)
	}
}
