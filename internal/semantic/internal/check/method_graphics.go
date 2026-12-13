package check

import (
	"fmt"
	"math"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) checkBuiltinGraphics(ref model.ExpressionReference, name string, spec contracts.BuiltinSpec) {
	a.checkGraphicsIDs(ref, spec.GraphicsIDs)
	a.checkGraphicsColors(ref, name, spec.GraphicsColors)
	if name == "CBGSETBUTTONSPRITE" {
		a.checkButtonSprite(ref)
	}
}

func (a *Checker) checkGraphicsIDs(ref model.ExpressionReference, indices []int) {
	for _, index := range indices {
		if value, known := methodInteger(ref, index); known && (value < 0 || int64(value) > math.MaxInt32) {
			a.methodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q is outside graphics ID range 0..2147483647", index+1, ref.Target))
		}
	}
}

func (a *Checker) checkGraphicsColors(ref model.ExpressionReference, name string, indices []int) {
	if name == "GCLEAR" && !validGraphicsID(ref) {
		return
	}
	for _, index := range indices {
		if index < len(ref.Arguments) {
			a.checkGraphicsColor(ref, index)
		}
	}
}

func validGraphicsID(ref model.ExpressionReference) bool {
	id, known := methodInteger(ref, 0)
	return known && id >= 0 && int64(id) <= math.MaxInt32
}

func (a *Checker) checkGraphicsColor(ref model.ExpressionReference, index int) {
	if value, known := methodInteger(ref, index); known && (value < 0 || int64(value) > math.MaxUint32) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q is outside ARGB range 0..4294967295", index+1, ref.Target))
	}
}

func (a *Checker) checkButtonSprite(ref model.ExpressionReference) {
	button, known := methodInteger(ref, 0)
	if !known || button < 0 || button > 0xffffff {
		return
	}
	for _, index := range []int{3, 4} {
		if value, known := methodInteger(ref, index); known && (value < math.MinInt32 || value > math.MaxInt32) {
			a.methodIssue(ref, "ERA178", fmt.Sprintf(
				"argument %d for built-in method %q is outside the signed 32-bit range", index+1, ref.Target,
			))
		}
	}
	if value, known := methodInteger(ref, 5); known && (value < math.MinInt32 || value > math.MaxInt32 || value == 0) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf(
			"argument 6 for built-in method %q must be a nonzero signed 32-bit value", ref.Target,
		))
	}
}
