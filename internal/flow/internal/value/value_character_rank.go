package value

func CharacterArrayDeclarationRank(count int, unknownArray bool, dimensions []int) Value {
	if count != 1 || unknownArray || len(dimensions) == 0 || len(dimensions) > 2 {
		return Constant(0)
	}
	for _, dimension := range dimensions {
		if dimension <= 0 {
			return Constant(0)
		}
	}
	return Constant(len(dimensions))
}
