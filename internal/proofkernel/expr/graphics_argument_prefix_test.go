package expr

import "testing"

func TestGraphicsArgumentPrefix(t *testing.T) {
	for _, test := range []struct {
		name   string
		symbol string
		values []Value
		want   int
	}{
		{name: "color", symbol: "GSETCOLOR", values: []Value{Constant(0), Constant(-1), Constant(1), Constant(1)}, want: 2},
		{name: "point", symbol: "GSETCOLOR", values: []Value{Constant(0), Constant(0), Constant(1 << 32), Constant(1)}, want: 3},
		{name: "rectangle", symbol: "GFILLRECTANGLE", values: []Value{Constant(0), Constant(0), Constant(0), Constant(0), Constant(1)}, want: 4},
		{name: "create interval", symbol: "GCREATE", values: []Value{Constant(0), Interval(1, 100), Interval(1, 100)}, want: 3},
		{name: "cbg point", symbol: "CBGSETG", values: []Value{Constant(0), Constant(1 << 32), Constant(1), Constant(1)}, want: 2},
		{name: "cbg depth", symbol: "CBGSETG", values: []Value{Constant(0), Constant(1), Constant(1), Constant(0)}, want: 4},
		{name: "button point", symbol: "CBGSETBUTTONSPRITE", values: []Value{Constant(0), String("a"), String("b"), Constant(1 << 32), Constant(1), Constant(1)}, want: 4},
		{name: "button depth", symbol: "CBGSETBUTTONSPRITE", values: []Value{Constant(0), String("a"), String("b"), Constant(0), Constant(0), Constant(0)}, want: 6},
		{name: "button tooltip", symbol: "CBGSETBUTTONSPRITE", values: []Value{Constant(0), String("a"), String("b"), Constant(0), Constant(0), Constant(1), String("tip")}, want: 7},
		{name: "sprite point", symbol: "SPRITEANIMEADDFRAME", values: []Value{String("a"), Constant(0), Constant(1 << 32), Constant(0), Constant(1), Constant(1), Constant(0), Constant(0), Constant(1)}, want: 3},
		{name: "sprite width", symbol: "SPRITEANIMEADDFRAME", values: []Value{String("a"), Constant(0), Constant(0), Constant(0), Constant(0), Constant(1), Constant(0), Constant(0), Constant(1)}, want: 5},
		{name: "sprite valid rectangle", symbol: "SPRITEANIMEADDFRAME", values: []Value{String("a"), Constant(0), Constant(0), Constant(0), Constant(1), Constant(1), Constant(0), Constant(0), Constant(1)}, want: 6},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := GraphicsArgumentPrefix(test.symbol, len(test.values), func(index int) (Value, bool) {
				return test.values[index], true
			})
			if got != test.want {
				t.Fatalf("prefix = %d, want %d", got, test.want)
			}
		})
	}
}
