package eval

import "testing"

func TestNormalizedConstConditions(t *testing.T) {
	for source, want := range map[string]int{
		`!(X != 0) && X > 0`:       0,
		`a < 0 && A > 0`:           0,
		`!(X < 0 || X >= 0)`:       0,
		`!(!(X < 0 || X >= 0))`:    1,
		`!(X < 0 && X >= 0)`:       1,
		`!(!(!(X != 0) && X > 0))`: 0,
	} {
		got, ok := evalConstCondition(source, nil)
		if !ok || got != want {
			t.Fatalf("%q = %d, %t; want %d, true", source, got, ok, want)
		}
	}
}

func TestNormalizedConstConditionsKeepAmbiguousInputsSilent(t *testing.T) {
	for _, source := range []string{
		`!(X != 0) && X == 0`,
		`!(RAND:2 != 0) && RAND:2 > 0`,
		`!(A:0 != 0) && A:0 > 0`,
		`!(F() != 0) && F() > 0`,
		`X++ >= 0 || X++ < 0`,
		`X++ < 0 && X++ >= 0`,
		`++X >= 0 || ++X < 0`,
		`--X < 0 || --X >= 0`,
		`X >= 0 || (++X && 0) || X < 0`,
		`X < 0 && (++X || 1) && X >= 0`,
	} {
		if got, ok := evalConstCondition(source, nil); ok {
			t.Fatalf("%q unexpectedly evaluated to %d", source, got)
		}
	}
}
