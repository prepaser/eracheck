package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestCopyBindsInputAtAssignment(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	lines := []string{"@MAIN", "USER_X=0", "USER_Y=USER_X+1", "USER_X=2", "USER_Y=USER_X+1"}
	authority, _ := dynamicMethodAuthority(t, policy, lines, nil)
	fn, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("missing function")
	}
	reads := NewRuntimeFactReads(fn.CFG, func(at int, fact string) (RuntimeFactTransition, bool) {
		return RuntimeFactTransition{Node: at, Witness: RuntimeFactWitness{
			Kind: RuntimeFactDirectAssignment, Source: lines[at+1], Fact: "USER_X", Target: "USER_X",
			Value: Constant(at), Declarations: []MutationDeclaration{{Name: "USER_X", Source: "#DIM USER_X"}},
		}}, at == 0 || at == 2
	})
	w := RuntimeFactWitness{
		Kind: RuntimeFactDirectAssignment, Source: lines[2], Fact: "USER_Y", Target: "USER_Y",
		Value: Constant(1), NamePolicy: policy, SyntaxPolicy: fn.CFG.SyntaxPolicy,
		Declarations: []MutationDeclaration{{Name: "USER_Y", Source: "#DIM USER_Y"}},
	}
	if !reads.BindCopy(&w, 1, "USER_X", Constant(0)) || !VerifyRuntimeFact(w) {
		t.Fatal("valid copy rejected")
	}
	if reads.Verify(3, "USER_X", Constant(0)) || !reads.Verify(3, "USER_X", Constant(2)) {
		t.Fatal("copy reused an overwritten value")
	}
	w.Value = Constant(0)
	if VerifyRuntimeFact(w) {
		t.Fatal("incorrect copied result accepted")
	}
}
