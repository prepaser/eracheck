package value

func SameProofValue(left, right Value) bool {
	return left.Kind == right.Kind && left.Min == right.Min && left.Max == right.Max &&
		left.Text == right.Text
}
