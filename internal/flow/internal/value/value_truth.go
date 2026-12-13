package value

func AbstractTruth(value Value) (canFalse, canTrue bool) {
	if !value.Known() {
		return true, true
	}
	return value.Min <= 0 && value.Max >= 0, value.Min < 0 || value.Max > 0
}
