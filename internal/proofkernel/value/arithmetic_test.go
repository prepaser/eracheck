package value

import "testing"

func TestStringRepetition(t *testing.T) {
	text := String("ab")
	for _, operands := range [][2]Value{{text, Constant(3)}, {Constant(3), text}} {
		if got := Binary("*", operands[0], operands[1]); got != String("ababab") {
			t.Fatalf("repetition = %#v", got)
		}
	}
	for _, count := range []int{-1, 10000, 2049} {
		if got := Binary("*", text, Constant(count)); got.Tracked() {
			t.Fatalf("repetition count %d = %#v", count, got)
		}
	}
	if got := Binary("*", text, Constant(0)); got != String("") {
		t.Fatalf("empty repetition = %#v", got)
	}
}
