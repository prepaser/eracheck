package certificate

import (
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
)

const AbstractFontSizeFact = "$PROFILE:FONT_SIZE"

func AbstractFontSize(state flowstate.Reader) int {
	if state != nil {
		if value, ok := state.LookupFact(flowstate.NewFactKey(AbstractFontSizeFact)); ok && value.IsConstant() && value.Min >= 8 {
			return value.Min
		}
	}
	return -1
}
