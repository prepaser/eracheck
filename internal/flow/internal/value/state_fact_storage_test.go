package value

import "testing"

func TestCharacterArrayFactRequiresCanonicalBuiltinBase(t *testing.T) {
	for _, test := range []struct {
		name string
		want bool
	}{
		{"$ARRAY:CFLAG:0", true},
		{"$ARRAY:cflag:0", false},
		{"$ARRAY:CſTR:0", false},
		{"$ARRAY:CSTR:0", true},
		{"$ARRAY:CFLAG", false},
		{"CFLAG:0", false},
	} {
		if got := CharacterArrayFact(test.name); got != test.want {
			t.Errorf("CharacterArrayFact(%q) = %v, want %v", test.name, got, test.want)
		}
	}
}
