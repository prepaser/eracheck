package expr

import "testing"

func TestArithmeticFaultDistinguishesFailureFromUnknown(t *testing.T) {
	for _, test := range []struct {
		source string
		fault  bool
	}{
		{"1 / 0", true},
		{"ABS(1 % 0)", true},
		{"(-9223372036854775807 - 1) / -1", true},
		{"(-9223372036854775807 - 1) % -1", true},
		{"9223372036854775807 + 1", false},
		{"1 << 64", false},
		{"0 && 1 / 0", false},
		{"1 || 1 / 0", false},
		{"ARG && 1 / 0", false},
		{"ARG ? 1 / 0 # 7", false},
		{"1 ? 7 # 1 / 0", false},
		{"MISSING(1 / 0)", false},
	} {
		t.Run(test.source, func(t *testing.T) {
			if fault := ArithmeticFault(test.source, nil, stringsUpper, nil); (fault != "") != test.fault {
				t.Fatalf("fault=%q, want failure=%t", fault, test.fault)
			}
		})
	}
}

func stringsUpper(value string) string {
	const delta = 'a' - 'A'
	result := []byte(value)
	for index, char := range result {
		if char >= 'a' && char <= 'z' {
			result[index] = char - delta
		}
	}
	return string(result)
}
