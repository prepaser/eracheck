package eval

import (
	"testing"
)

func TestConcreteOracleContainsEveryAbstractResult(t *testing.T) {
	for _, op := range []string{"+", "-", "*", "/", "%", "<<", ">>", "==", "!=", "<", "<=", ">", ">=", "&&", "||"} {
		for leftMin := -3; leftMin <= 3; leftMin++ {
			for leftMax := leftMin; leftMax <= 3; leftMax++ {
				for rightMin := -3; rightMin <= 3; rightMin++ {
					for rightMax := rightMin; rightMax <= 3; rightMax++ {
						got := EvalAbstractBinary(op, interval(leftMin, leftMax), interval(rightMin, rightMax))
						if !got.Known() {
							continue
						}
						for left := leftMin; left <= leftMax; left++ {
							for right := rightMin; right <= rightMax; right++ {
								value, ok := independentRuntimeIntBinary(op, left, right)
								if ok && (value < got.Min || value > got.Max) {
									t.Fatalf("%d..%d %s %d..%d: %d is outside %d..%d", leftMin, leftMax, op, rightMin, rightMax, value, got.Min, got.Max)
								}
							}
						}
					}
				}
			}
		}
	}
}
