package check

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestConstructionSelectorUnknownTargetPolicy(t *testing.T) {
	characterArray := model.ValueDeclaration{Character: true, Dimensions: []int{1}}
	for _, tc := range []struct {
		setting model.TriState
		want    int
	}{
		{model.TriEnabled, ConstructionRank},
		{model.TriDisabled, ConstructionValid},
		{model.TriUnknown, ConstructionUncertain},
	} {
		if got := ConstructionSelector(characterArray, []model.ExprID{1}, tc.setting); got != tc.want {
			t.Errorf("setting %v: got %d, want %d", tc.setting, got, tc.want)
		}
	}
}
