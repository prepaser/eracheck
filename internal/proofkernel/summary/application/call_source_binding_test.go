package application

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func TestCallSourceBindsConstantActualValues(t *testing.T) {
	names := policy.DefaultNamePolicy()
	for _, tc := range []struct {
		original, candidate string
		want                bool
	}{
		{"USER_F(1)", "CALL USER_F(1)", true},
		{"USER_F(1+1)", "CALL USER_F(2)", true},
		{"USER_F(1)", "CALL USER_F(0)", false},
		{"USER_F(1,2)", "CALL USER_F(2,1)", false},
		{"USER_F(1)", "CALL USER_G(1)", false},
		{"USER_F(USER_A)", "CALL USER_F(USER_A)", true},
		{"USER_F(USER_A)", "CALL USER_F(USER_B)", false},
		{"USER_F(RAND(2))", "CALL USER_F(RAND(2))", true},
		{"USER_F(++USER_A)", "CALL USER_F(++USER_A)", true},
		{"USER_F(++USER_A)", "CALL USER_F(++USER_B)", false},
		{"USER_F(0&&++USER_A)", "CALL USER_F(0)", false},
		{"USER_F(0?++USER_A#1)", "CALL USER_F(1)", false},
	} {
		original, ok := syntax.Parse(syntax.NewArena(), tc.original, names, policy.DefaultSyntaxPolicy())
		if !ok {
			t.Fatalf("cannot parse %s", tc.original)
		}
		w := CallSiteWitness{Source: tc.candidate, NamePolicy: names, SyntaxPolicy: policy.DefaultSyntaxPolicy()}
		if got := sourceCallMatches(w, original); got != tc.want {
			t.Errorf("%s and %s: %t", tc.original, tc.candidate, got)
		}
	}
}
