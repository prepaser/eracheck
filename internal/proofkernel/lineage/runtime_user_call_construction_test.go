package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestUserCallConstructionZeroBindsArgumentsAndSource(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	for _, tc := range []struct {
		name, statement, header string
		want                    bool
	}{
		{"zero division", "PRINTV RAND(1/0),++USER_Z", "@RAND(ARG)", true},
		{"zero remainder", "PRINTV RAND(1%0),++USER_Z", "@RAND(ARG)", true},
		{"nonzero", "PRINTV RAND(1/1),++USER_Z", "@RAND(ARG)", false},
		{"different kind", "PRINTV RAND(1/0),++USER_Z", "@RAND(ARGS)", false},
		{"wrong arity", "PRINTV RAND(1/0),++USER_Z", "@RAND(ARG,ARG:1)", false},
		{"other builtin", "PRINTV REPLACE(1/0),++USER_Z", "@REPLACE(ARG)", false},
		{"invalid later target", "PRINTV RAND(1/0),++USER_MISSING", "@RAND(ARG)", false},
		{"earlier unsafe expression", "PRINTV 1/0,RAND(1/0),++USER_Z", "@RAND(ARG)", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := []string{"@MAIN", "#DIM USER_Z", "SKIPDISP 1", tc.statement, "RETURN", tc.header, "#FUNCTION", "RETURNF 1"}
			authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
			shadow, ok := authority.IssueFunctionShadowAuthority()
			if !ok {
				t.Fatal("missing shadow authority")
			}
			function, ok := engine.CurrentSourceFunction(authority, "MAIN")
			if !ok {
				t.Fatal("missing source function")
			}
			at, site := -1, uint64(0)
			for i, node := range function.CFG.Nodes {
				if node.Source == tc.statement {
					at = i
				}
			}
			for _, line := range function.SourceLines {
				if line.Source == tc.statement {
					site = line.ID
				}
			}
			if got := CertifiesUserCallConstructionZero(function.CFG, at, site, &shadow); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			if tc.want && (CertifiesUserCallConstructionZero(function.CFG, at, site+1, &shadow) || CertifiesUserCallConstructionZero(function.CFG, at, site, nil)) {
				t.Fatal("unbound claim accepted")
			}
		})
	}
}
