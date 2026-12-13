package expr

import (
	"math"
	"testing"
)

func TestSpriteRectangleLimitsFollowRuntimeBounds(t *testing.T) {
	for _, test := range []struct {
		x, width       int
		modern, legacy bool
	}{
		{8192, 1, true, true},
		{8192, -1, true, false},
		{-1, 1, true, false},
		{0, 1, false, false},
		{math.MaxInt32, 1, true, true},
	} {
		for _, profile := range []EngineProfile{EngineCommon, EngineEmueraEM, EngineEmuera1824} {
			want := test.modern && test.legacy
			if profile == EngineEmueraEM {
				want = test.modern
			} else if profile == EngineEmuera1824 {
				want = test.legacy
			}
			if got := SpriteRectangleOutsideImageLimits(test.x, 0, test.width, 1, profile); got != want {
				t.Errorf("x=%d width=%d profile=%v: outside=%v want=%v", test.x, test.width, profile, got, want)
			}
		}
	}
}
