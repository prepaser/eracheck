package expr

import "math"

// GraphicsArgumentPrefix returns the arguments a graphics method reaches before
// its first range check can stop evaluation.
func GraphicsArgumentPrefix(name string, count int, valueAt func(int) (Value, bool)) int {
	if count <= 0 {
		return 0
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
	validButton := func(index int) bool {
		value, valid := known(index)
		return valid && value.Known() && value.Min >= 0 && value.Max <= 0xffffff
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
	case "GCLEAR":
		if !validColor(1) {
			return min(2, count)
		}
	case "CBGSETG":
		if !validInt(1, false) {
			return min(2, count)
		}
		if !validInt(2, false) {
			return stopAfter(2)
		}
	case "CBGSETBUTTONSPRITE":
		if !validButton(0) {
			return stopAfter(0)
		}
		if !validInt(3, false) {
			return stopAfter(3)
		}
		if !validInt(4, false) {
			return stopAfter(4)
		}
		if !validInt(5, true) {
			return stopAfter(5)
		}
		return count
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
