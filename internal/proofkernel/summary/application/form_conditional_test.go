package application

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestFormConditionalRangeSelectsOnlyProvenTarget(t *testing.T) {
	for _, tc := range []struct {
		rangeValue     value.Value
		source, target string
		want           bool
	}{
		{value.Interval(0, 1), `%(X ? "F" # "F")%`, "F", true},
		{value.Interval(0, 1), `%(X ? "F" # "G")%`, "F", false},
		{value.Interval(1, 4), `%(X ? "F" # "G")%`, "F", true},
		{value.Interval(-4, -1), `%(X ? "F" # "G")%`, "F", true},
		{value.Interval(-1, 1), `%(X ? "F" # "G")%`, "F", false},
		{value.Interval(1, 4), `%(X ? "F" # 7)%`, "F", false},
		{value.String("1"), `%(X ? "F" # "F")%`, "F", false},
	} {
		facts := []FormFact{{Name: "X", Value: tc.rangeValue, Present: true, Auth: "range"}}
		if _, got := VerifyFormTargetFacts(tc.source, tc.target, facts); got != tc.want {
			t.Errorf("%s with %+v: got %v, want %v", tc.source, tc.rangeValue, got, tc.want)
		}
	}
}
