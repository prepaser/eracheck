package mutation

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func TestCanonicalTargetRequiresPureConstantIndexes(t *testing.T) {
	for _, tc := range []struct {
		source, want string
		valid        bool
	}{
		{"USER_A:(0+1)", "USER_A:1", true},
		{"USER_A:(2*2-3):(8/2)", "USER_A:1:4", true},
		{"USER_A:(1<<2)", "USER_A:4", true},
		{"USER_A:(1/0)", "", false},
		{"USER_A:(1%0)", "", false},
		{"USER_A:(USER_N+1)", "", false},
		{"USER_A:(USER_N++)", "", false},
		{"USER_A:(0&&USER_N++)", "", false},
		{"USER_A:(1||1/0)", "", false},
		{"USER_A:(RANDOM(2))", "", false},
	} {
		got, ok := CanonicalTargetWithPolicy(tc.source, policy.DefaultNamePolicy())
		if ok != tc.valid || got != tc.want {
			t.Errorf("CanonicalTargetWithPolicy(%q) = %q, %t, want %q, %t", tc.source, got, ok, tc.want, tc.valid)
		}
	}

	arena := syntax.NewArena()
	operator := arena.Intern("+")
	root := arena.Add(syntax.Node{Kind: syntax.Unary, Symbol: operator, Left: 1})
	if _, ok := ExactInteger(arena.Ref(root)); ok {
		t.Fatal("cyclic expression accepted as a constant")
	}
}

func TestQualifiedLocalCanonicalTargetUsesFunctionPolicy(t *testing.T) {
	names := policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchFold, Labels: policy.NameMatchExact, Configured: true}
	for _, test := range []struct{ source, want string }{
		{"LOCAL@other", "LOCAL@OTHER"},
		{"LOCAL@other:0", "LOCAL@OTHER:0"},
		{"local@other:1", "local@OTHER:1"},
		{"USER_N@other:0", "USER_N@other:0"},
	} {
		got, ok := CanonicalTargetWithPolicy(test.source, names)
		if !ok || got != test.want {
			t.Errorf("CanonicalTargetWithPolicy(%q) = %q, %t, want %q", test.source, got, ok, test.want)
		}
	}
	target, ok := NormalizeMutationTargetWithPolicy(MutationTarget{Kind: MutationGlobalElement, Name: "LOCAL@other", Suffix: ":0"}, names)
	if !ok || target.Name != "LOCAL@OTHER" || target.Suffix != ":0" {
		t.Fatalf("normalized effect target = %+v, %t", target, ok)
	}
}
