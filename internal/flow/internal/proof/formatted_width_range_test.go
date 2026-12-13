package proof

import (
	"math"
	"strconv"
	"testing"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestFormattedMinimumWidth(t *testing.T) {
	if strconv.IntSize < 64 {
		t.Skip("requires 64-bit integer ranges")
	}
	period := int64(1) << 32
	for _, tc := range []struct {
		name  string
		value flowvalue.Value
		want  int64
	}{
		{"unknown", flowvalue.Unknown(), math.MinInt32},
		{"positive", flowvalue.Interval(0, 1), 0},
		{"negative to positive", flowvalue.Interval(-3, 2), -3},
		{"cross signed boundary", flowvalue.Interval(math.MaxInt32, int(period/2)), math.MinInt32},
		{"cross unsigned boundary", flowvalue.Interval(int(period-1), int(period)), -1},
		{"wrapped positive", flowvalue.Interval(int(period), int(period+1)), 0},
		{"full cycle", flowvalue.Interval(0, int(period)), math.MinInt32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := formattedMinimumWidth(tc.value); got != tc.want {
				t.Fatalf("minimum = %d, want %d", got, tc.want)
			}
		})
	}
}
