package expr

import "testing"

func TestRuntimeIntegerLiteralBoundaries(t *testing.T) {
	for _, test := range []struct {
		source string
		value  int
		valid  bool
	}{
		{"", 0, true}, {"abc", 0, true}, {" 1", 0, true}, {"1 ", 0, true},
		{"1.", 1, true}, {"1.2", 1, true}, {"123abc", 0, true},
		{"0x", 0, true}, {"0xG", 0, true}, {"0b", 0, true},
		{"0x8000000000000000", MinInteger(), true}, {"0xFFFFFFFFFFFFFFFF", -1, true},
		{"0xFFFFFFFFFFFFFFFE", -2, true}, {"0x10000000000000000", 0, false},
		{"-9223372036854775808", MinInteger(), true}, {"9223372036854775808", 0, false},
		{"0x+1", 1, true}, {"0x-1", 0, false}, {"0b+1", 1, true}, {"0b-1", 0, false},
		{"0b2", 0, false}, {"1e", 0, false}, {"1e999", 0, false}, {"1e-999", 0, true},
		{"+", 0, true}, {"-", 0, true}, {"+abc", 0, true}, {"-abc", 0, true},
		{"+x", 0, true}, {"-.1", 0, true}, {"0x+", 0, false},
	} {
		result := ParseRuntimeInteger(test.source, "emuera-1824")
		value, valid := result.Value, result.Known && !result.Fault
		if value != test.value || valid != test.valid {
			t.Errorf("ParseRuntimeInteger(%q) = %d/%v, want %d/%v", test.source, value, valid, test.value, test.valid)
		}
	}
}

func TestRuntimeIntegerLiteralUnknownUnicodeInput(t *testing.T) {
	result := ParseRuntimeInteger("١", "emuera-1824")
	if result.Known || result.Fault {
		t.Fatalf("unicode leading digit result = %#v, want unknown non-fault", result)
	}
	if value, valid := result.Value, result.Known && !result.Fault; value != 0 || valid {
		t.Fatalf("unicode leading digit = %d/%v, want unknown zero", value, valid)
	}
	result = ParseRuntimeInteger("1١", "emuera-1824")
	if value, valid := result.Value, result.Known && !result.Fault; value != 0 || valid {
		t.Fatalf("unicode trailing digit = %d/%v, want unknown zero", value, valid)
	}
}
