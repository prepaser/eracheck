package check

import (
	"math"
	"testing"
)

func TestMalformedMethodRegexOnlyRejectsDefiniteSyntaxErrors(t *testing.T) {
	for _, pattern := range []string{`(?<name>word)`, `[a-z-[aeiou]]`, `(?i)^name$`, `[]a(]`, `[^](]`, `[^^]`, `(?#ignored [)`} {
		if malformedMethodRegex(pattern) {
			t.Errorf("valid .NET regex %q was rejected", pattern)
		}
	}
	for _, pattern := range []string{`(`, `)`, `[`, `\`} {
		if !malformedMethodRegex(pattern) {
			t.Errorf("malformed regex %q was accepted", pattern)
		}
	}
}

func TestMethodPowerRejectsSignedMinimumResult(t *testing.T) {
	if !methodPowerOverflows(-2, 63) {
		t.Fatal("POWER(-2, 63) must fail the runtime boundary check")
	}
	if !methodPowerOverflows(2, 63) || !methodPowerOverflows(-2, 64) {
		t.Fatal("signed 64-bit power overflow was not detected")
	}
	if !methodPowerOverflows(math.MaxInt64, 1) || methodPowerOverflows(math.MaxInt64-1024, 1) {
		t.Fatal("runtime floating-point boundary was classified incorrectly")
	}
	if !methodPowerOverflows(0, -1) || methodPowerOverflows(2, -1) {
		t.Fatal("negative exponent overflow was classified incorrectly")
	}
}

func TestTrimTrailingOmittedPreservesNonBreakingSpaceActual(t *testing.T) {
	arguments := trimTrailingOmitted([]string{"\u00a0"})
	if len(arguments) != 1 {
		t.Fatal("NBSP-only actual was treated as omitted")
	}
}
