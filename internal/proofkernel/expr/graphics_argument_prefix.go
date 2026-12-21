package expr

import (
	"math"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
)

// GraphicsArgumentCounts separates guaranteed execution from dependency discovery.
// A missing buffer stops GCLEAR only after the color has been evaluated.
func GraphicsArgumentCounts(name string, count int, c ArgumentEvaluationContext) (required, possible int, guarded bool) {
	required, possible, buffer, guarded := GraphicsArgumentBounds(name, count, c)
	if !buffer.Constant() || c.ResourcePresent == nil {
		return required, possible, guarded
	}
	if present, known := c.ResourcePresent("graphics", buffer); known {
		if present {
			required = possible
		} else {
			possible = required
		}
	}
	return required, possible, guarded
}

// GraphicsArgumentBounds leaves a buffer-dependent suffix for the caller to resolve.
func GraphicsArgumentBounds(name string, count int, c ArgumentEvaluationContext) (required, possible int, buffer Value, guarded bool) {
	guards, bufferFrom := contracts.GraphicsGuards(name, count, c.Profile == EngineEmueraEM)
	if len(guards) == 0 {
		return 0, count, Unknown(), false
	}
	required, possible, selector := graphicsRangeLimits(guards, count, c.ValueAt)
	if required < count || bufferFrom == 0 || count <= bufferFrom {
		return required, possible, Unknown(), true
	}
	return bufferFrom, count, selector, true
}

func graphicsRangeLimits(guards []contracts.GraphicsGuard, count int, valueAt func(int) (Value, bool)) (required, possible int, selector Value) {
	for _, g := range guards {
		next := g.Index + 1
		if next >= count {
			break
		}
		if valueAt == nil {
			return next, count, selector
		}
		v, known := valueAt(g.Index)
		if !known || !v.Known() {
			return next, count, selector
		}
		if int64(v.Max) < g.Min || int64(v.Min) > g.Max || g.Nonzero && v.Min == 0 && v.Max == 0 {
			return next, next, selector
		}
		if int64(v.Min) < g.Min || int64(v.Max) > g.Max || g.Nonzero && v.Min <= 0 && v.Max >= 0 {
			return next, count, selector
		}
		if g.Index == 0 {
			selector = v
		}
	}
	return count, count, selector
}

// GraphicsArgumentPrefix returns the arguments a graphics method reaches before
// its first range check can stop evaluation.
func GraphicsArgumentPrefix(name string, count int, valueAt func(int) (Value, bool)) int {
	if count <= 0 {
		return 0
	}
	if guards, _ := contracts.GraphicsGuards(name, count, true); len(guards) > 0 {
		required, _, _ := graphicsRangeLimits(guards, count, valueAt)
		return required
	}
	known := func(index int) (Value, bool) {
		if index < 0 || index >= count || valueAt == nil {
			return Unknown(), false
		}
		return valueAt(index)
	}
	validInt := func(index int, nonzero bool) bool {
		value, valid := known(index)
		return valid && value.Known() && int64(value.Min) >= math.MinInt32 && int64(value.Max) <= math.MaxInt32 && (!nonzero || value.Min > 0 || value.Max < 0)
	}
	validColor := func(index int) bool {
		value, valid := known(index)
		return valid && value.Known() && value.Min >= 0 && uint64(value.Max) <= uint64(math.MaxUint32)
	}
	stopAfter := func(index int) int { return min(index+1, count) }
	switch name {
	case "GCREATE":
		if !validInt(1, false) {
			return min(2, count)
		}
		if !validInt(2, false) {
			return stopAfter(2)
		}
	case "GSETCOLOR":
		if !validColor(1) {
			return min(2, count)
		}
		if !validInt(2, false) {
			return stopAfter(2)
		}
		if !validInt(3, false) {
			return stopAfter(3)
		}
	case "GFILLRECTANGLE":
		for index := 1; index < count; index++ {
			if !validInt(index, index >= 3) {
				return stopAfter(index)
			}
		}
	case "CBGSETG":
		if !validInt(1, false) {
			return min(2, count)
		}
		if !validInt(2, false) {
			return stopAfter(2)
		}
	case "SPRITEANIMEADDFRAME":
		if !validInt(1, false) {
			return min(2, count)
		}
		for index := 2; index < 6; index++ {
			if !validInt(index, index >= 4) {
				return stopAfter(index)
			}
		}
		return min(6, count)
	}
	return count
}
