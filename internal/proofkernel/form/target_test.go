package form

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestLookupTimeAndKnownVariableValues(t *testing.T) {
	resolver := Resolver{
		Names: policy.DefaultNamePolicy(),
		Variable: func(name string) (value.Value, bool) {
			switch name {
			case "USER_S":
				return value.String("FOO"), true
			case "USER_N":
				return value.Constant(1), true
			case "ARG":
				return value.Constant(0), true
			default:
				return value.Unknown(), false
			}
		},
		IntegerCall: value.IntegerBuiltin,
		RuntimeCall: func(name string, arity int) bool {
			return (name == "ABS" || name == "SIGN") && arity == 1
		},
	}
	for _, tc := range []struct {
		source string
		target string
		lookup Lookup
	}{
		{"L{1?1#ABS(ARG:1)}", "L1", Runtime},
		{"L{1?1#ABS(SIGN(ARG:1))}", "L1", Runtime},
		{"L{1?1#MISSING(ARG:1)}", "L1", Unknown},
		{"L{1?1#ABS(UNKNOWN)}", "L1", Unknown},
		{"L{1?1#ABS(-1)}", "L1", Static},
		{"L{ARG}", "L0", Runtime},
		{"L{ABS(ARG)}", "L0", Runtime},
		{"%USER_S%", "FOO", Runtime},
		{"%USER_S:0%", "FOO", Runtime},
		{"%USER_S:1%", "", Runtime},
		{"%USER_S:ARG%", "FOO", Runtime},
		{"%USER_S:ARG:1%", "", Runtime},
		{"L{USER_N}", "L1", Runtime},
		{"L{ABS(USER_N)}", "L1", Runtime},
	} {
		got := resolver.Resolve(tc.source)
		if got.Target != tc.target || got.Lookup != tc.lookup {
			t.Errorf("%q: target=%q lookup=%v, want %q and %v", tc.source, got.Target, got.Lookup, tc.target, tc.lookup)
		}
	}
}

func TestResolverUsesTheRequestedElement(t *testing.T) {
	resolver := Resolver{
		Names: policy.DefaultNamePolicy(),
		Variable: func(name string) (value.Value, bool) {
			if name == "ARG" {
				return value.Constant(1), true
			}
			return value.String("BARE"), true
		},
		Element: func(name string, indexes []int) (value.Value, bool) {
			if name == "USER_S" && len(indexes) == 1 && indexes[0] == 1 {
				return value.String("INDEXED"), true
			}
			return value.Unknown(), true
		},
	}
	for _, tc := range []struct{ source, target string }{
		{"%USER_S%", "BARE"},
		{"%USER_S:1%", "INDEXED"},
		{"%USER_S:(2-1)%", "INDEXED"},
		{"%USER_S:ARG%", "INDEXED"},
		{"%USER_S:0%", ""},
	} {
		if got := resolver.Resolve(tc.source); got.Target != tc.target || got.Lookup != Runtime {
			t.Errorf("%s: got %+v, want %q", tc.source, got, tc.target)
		}
	}
}
