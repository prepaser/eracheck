package lineage

import "testing"

func TestLoadConstructionZero(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	for _, tc := range []struct {
		name        string
		declaration string
		previous    string
		mode        string
		want        bool
	}{
		{"initial zero", "#DIM USER_X", "USER_X=1", "1/(++USER_X-1)", true},
		{"modulo", "#DIM USER_X", "USER_X=1", "1%(++USER_X-1)", true},
		{"safe increment", "#DIM USER_X", "USER_X=1", "1/(++USER_X)", false},
		{"post increment", "#DIM USER_X", "USER_X=1", "1/(USER_X++)", true},
		{"explicit initial value", "#DIM USER_X=1", "USER_X=1", "1/(++USER_X-1)", false},
		{"other initializer", "#DIM USER_X", "#DIM USER_B=++USER_X", "1/(++USER_X-1)", false},
		{"unknown earlier call", "#DIM USER_X", "PRINTV ABS(1)", "1/(++USER_X-1)", false},
		{"nonmutating", "#DIM USER_X", "USER_X=1", "1/USER_X", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statement := `PRINTV GETNUM(USER_A,"key",` + tc.mode + `)`
			lines := []string{"@MAIN", "#DIM USER_A,3", tc.declaration, tc.previous, statement, "RETURN"}
			_, shadow, function := sourceFixture(t, policy, lines)
			at, site := -1, uint64(0)
			for i, node := range function.CFG.Nodes {
				if node.Source == statement {
					at = i
				}
			}
			for _, line := range function.SourceLines {
				if line.Source == statement {
					site = line.ID
				}
			}
			if got := CertifiesLoadConstructionZero(function.CFG, at, site, &shadow); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
