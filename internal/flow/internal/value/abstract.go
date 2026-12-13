package value

func Lower(left, right int) int {
	if left < right {
		return left
	}
	return right
}

func Higher(left, right int) int {
	if left > right {
		return left
	}
	return right
}
