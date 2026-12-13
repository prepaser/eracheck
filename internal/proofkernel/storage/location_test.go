package storage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestScopedNameBindsFunctionAndVariablePolicies(t *testing.T) {
	mixed := policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchFold, Labels: policy.NameMatchExact, Configured: true}
	exactFunctions := policy.NamePolicy{Variables: policy.NameMatchFold, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}
	for _, test := range []struct {
		name, owner string
		policy      policy.NamePolicy
		want        string
	}{
		{"LOCAL@Main", "main", policy.NamePolicy{}, "LOCAL"},
		{"LOCAL@Other", "main", policy.NamePolicy{}, "LOCAL@OTHER"},
		{"LOCAL@Main", "main", mixed, "LOCAL"},
		{"LOCAL@Other", "main", mixed, "LOCAL@OTHER"},
		{"local@Other", "main", mixed, "local@OTHER"},
		{"USER_N@Other", "main", mixed, "USER_N@Other"},
		{"local@main", "MAIN", exactFunctions, "LOCAL@main"},
		{"local@MAIN", "MAIN", exactFunctions, "LOCAL"},
	} {
		got, ok := ScopedName(test.policy, test.name, test.owner)
		if !ok || got != test.want {
			t.Errorf("ScopedName(%q, %q) = %q, %t, want %q", test.name, test.owner, got, ok, test.want)
		}
	}
	unknown := policy.NamePolicy{Variables: policy.NameMatchFold, Functions: policy.NameMatchUnknown, Configured: true}
	if _, ok := ScopedName(unknown, "LOCAL@OTHER", "MAIN"); ok {
		t.Fatal("accepted unknown function-name policy")
	}
}

func TestQualifiedNamesDoNotAdmitMalformedOrOrdinarySymbols(t *testing.T) {
	for _, input := range []string{"LOCAL", "LOCAL@", "@MAIN", "LOCAL@A@B", "USER_N@MAIN"} {
		if _, _, ok := SplitQualifiedLocal(input); ok {
			t.Errorf("accepted %q as qualified local", input)
		}
	}
}

func TestParseFactLocation(t *testing.T) {
	for _, test := range []struct {
		name string
		want FactLocation
	}{
		{"USER_N", FactLocation{Base: "USER_N"}},
		{"$ARRAY:USER_N:0", FactLocation{Base: "USER_N", Indexes: "0", Array: true, Indexed: true}},
		{"$ARRAY:LOCAL@OTHER:1:2", FactLocation{Base: "LOCAL@OTHER", Indexes: "1:2", Array: true, Indexed: true}},
		{"$ARRAY:USER_N", FactLocation{Base: "USER_N", Array: true}},
	} {
		if got := ParseFact(test.name); got != test.want {
			t.Errorf("ParseFact(%q) = %+v, want %+v", test.name, got, test.want)
		}
		if got := ParseFact(test.name).String(); got != test.name {
			t.Errorf("ParseFact(%q).String() = %q", test.name, got)
		}
	}
}

func TestAllZeroIndexes(t *testing.T) {
	for _, test := range []struct {
		name string
		want bool
	}{
		{"USER_N", false},
		{"$ARRAY:USER_N", false},
		{"$ARRAY:USER_N:", false},
		{"$ARRAY::0", false},
		{"$ARRAY:USER_N:0", true},
		{"$ARRAY:USER_N:0:0", true},
		{"$ARRAY:USER_N:0:1", false},
		{"$ARRAY:USER_N:0:", false},
		{"$ARRAY:USER_N:00", false},
	} {
		if got := ParseFact(test.name).AllZeroIndexes(); got != test.want {
			t.Errorf("AllZeroIndexes(%q) = %t, want %t", test.name, got, test.want)
		}
	}
}

func TestFactsMayOverlap(t *testing.T) {
	for _, test := range []struct {
		left, right string
		want        bool
	}{
		{"USER_A", "USER_A", true},
		{"USER_A", "$ARRAY:USER_A:0", true},
		{"$ARRAY:USER_A:0", "USER_A", true},
		{"$ARRAY:USER_C:1", "$ARRAY:USER_C:0:1", true},
		{"$ARRAY:USER_C:0:1", "$ARRAY:USER_C:1", true},
		{"$ARRAY:USER_A:0", "$ARRAY:USER_A:1", false},
		{"$ARRAY:USER_A:0", "$ARRAY:USER_B:0", false},
		{"$ARRAY:USER_A", "$ARRAY:USER_A:1", true},
		{"$ARRAY:USER_A:1", "$ARRAY:USER_A", true},
		{"$ARRAY:USER_A", "USER_A", true},
		{"$ARRAY:USER_A:USER_I", "$ARRAY:USER_A:1", true},
		{"$ARRAY:USER_A:01", "$ARRAY:USER_A:1", true},
	} {
		if got := FactsMayOverlap(test.left, test.right); got != test.want {
			t.Errorf("FactsMayOverlap(%q, %q) = %t, want %t", test.left, test.right, got, test.want)
		}
	}
}
