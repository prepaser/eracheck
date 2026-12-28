package source

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestSourceDeclarationsNamePolicy(t *testing.T) {
	reader := &testReader{identities: []string{"main.erb"}, lines: [][]Line{{
		{ID: 1, Line: 1, Text: "@Test", Active: true},
		{ID: 2, Line: 2, Text: "#DIM User_X", Active: true},
	}}}
	for _, tc := range []struct {
		name            string
		names           policy.NamePolicy
		owner, variable string
		want            int
	}{
		{"fold", policy.DefaultNamePolicy(), "test", "user_x", 1},
		{"exact match", policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}, "Test", "User_X", 1},
		{"exact function", policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}, "test", "User_X", 0},
		{"exact variable", policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}, "Test", "user_x", 0},
		{"definition policy", policy.NamePolicy{Variables: policy.NameMatchFold, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}, "Test", "user_x", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			catalog := CompileDeclarationSnapshot(reader, tc.names)
			if got := len(catalog.SourceDeclarations(DeclarationArray, tc.owner, tc.variable)); got != tc.want {
				t.Fatalf("declarations=%d, want %d", got, tc.want)
			}
		})
	}
}
