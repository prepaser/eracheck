package value

import "testing"

func TestShift64Runtime(t *testing.T) {
	for _, tc := range []struct {
		left, count int64
		leftShift   bool
		want        int64
	}{
		{1, 64, true, 1},
		{1, 65, true, 2},
		{1, -1, true, -9223372036854775808},
		{9223372036854775807, 1, true, -2},
		{-1, 1, true, -2},
		{5, 65, false, 2},
		{-8, -63, false, -4},
		{9223372036854775807, -1, false, 0},
		{1, 4294967296, true, 1},
	} {
		if got := Shift64(tc.left, tc.count, tc.leftShift); got != tc.want {
			t.Errorf("Shift64(%d, %d, %t) = %d, want %d", tc.left, tc.count, tc.leftShift, got, tc.want)
		}
		if int64(int(tc.left)) == tc.left && int64(int(tc.count)) == tc.count && int64(int(tc.want)) == tc.want {
			got, ok := Shift(int(tc.left), int(tc.count), tc.leftShift)
			if !ok || int64(got) != tc.want {
				t.Errorf("Shift(%d, %d, %t) = %d, %t, want %d", tc.left, tc.count, tc.leftShift, got, ok, tc.want)
			}
		}
	}
}

func TestShiftInterval(t *testing.T) {
	for _, tc := range []struct{ left, right, want Value }{
		{Interval(-2, 2), Constant(1), Interval(-4, 4)},
		{Interval(-2, 2), Constant(65), Interval(-4, 4)},
		{Interval(1, MaxInt()), Constant(1), Unknown()},
		{Interval(0, 1), Interval(1, 2), Unknown()},
	} {
		if got := Binary("<<", tc.left, tc.right); got != tc.want {
			t.Errorf("%v << %v = %v, want %v", tc.left, tc.right, got, tc.want)
		}
	}
}
