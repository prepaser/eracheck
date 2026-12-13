package loop

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func TestForAccessOrdinalFollowsRHSFirstDivision(t *testing.T) {
	roots, ok := guardedSafeRoots(syntax.NewArena(), `RESULT = USER_A:LOCAL / USER_B:LOCAL`)
	if !ok {
		t.Fatal("FOR expression roots were not parsed")
	}
	names := policy.DefaultNamePolicy()
	found, ok := guardedSafeFindAccess(roots, "USER_B", 0, names)
	if !ok || !found.value.Valid() || !names.Equal(policy.NameVariables, found.value.Symbol(), "USER_B") {
		t.Fatalf("RHS array access was not first: found=%+v ok=%v", found, ok)
	}
}
