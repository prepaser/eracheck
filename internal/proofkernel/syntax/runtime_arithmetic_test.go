package syntax

import (
	"strconv"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestBinaryResultUsesRuntimeWrappingForExactIntegers(t *testing.T) {
	if strconv.IntSize != 64 {
		t.Skip("signed 64-bit constants require a 64-bit int")
	}
	wide := int64(1) << 62
	large := int(wide)
	for _, tc := range []struct {
		op          string
		left, right value.Value
		want        value.Value
		state       ConstantState
	}{
		{"+", value.Constant(value.MaxInt()), value.Constant(1), value.Constant(value.MinInt()), ConstantKnown},
		{"-", value.Constant(value.MinInt()), value.Constant(1), value.Constant(value.MaxInt()), ConstantKnown},
		{"*", value.Constant(large), value.Constant(4), value.Constant(0), ConstantKnown},
		{"*", value.Interval(large, large+1), value.Constant(4), value.Unknown(), ConstantUnknown},
		{"/", value.Constant(value.MinInt()), value.Constant(-1), value.Unknown(), ConstantFault},
		{"%", value.Constant(1), value.Constant(0), value.Unknown(), ConstantFault},
	} {
		got := BinaryResult(tc.op, KnownConstant(tc.left), KnownConstant(tc.right))
		if got.State != tc.state || got.Value != tc.want {
			t.Errorf("%v %s %v = %+v, want %v/%v", tc.left, tc.op, tc.right, got, tc.want, tc.state)
		}
	}
}
