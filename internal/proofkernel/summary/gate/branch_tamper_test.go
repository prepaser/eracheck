package gate

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestBranchProgramMutationsChangeFingerprint(t *testing.T) {
	for _, mutate := range []func(*branchReturnProgram){
		func(p *branchReturnProgram) { p.parameters[0] = "OTHER" },
		func(p *branchReturnProgram) { p.root.whenTrue = p.root.whenFalse },
		func(p *branchReturnProgram) { p.defaults[0] = value.Constant(4) },
	} {
		arena := syntax.NewArena()
		condition, ok := syntax.Parse(arena, "ARG", policy.NamePolicy{}, policy.SyntaxPolicy{})
		if !ok {
			t.Fatal("could not parse condition")
		}
		first, ok := syntax.Parse(arena, "1", policy.NamePolicy{}, policy.SyntaxPolicy{})
		if !ok {
			t.Fatal("could not parse true branch")
		}
		second, ok := syntax.Parse(arena, "0", policy.NamePolicy{}, policy.SyntaxPolicy{})
		if !ok {
			t.Fatal("could not parse false branch")
		}
		g := BranchReturnGate{name: "CHOOSE", program: &branchReturnProgram{parameters: []string{"ARG"}, defaults: []value.Value{value.Constant(3)}, defaultKnown: []bool{true}, root: &branchReturnNode{condition: condition, whenTrue: &branchReturnNode{value: first}, whenFalse: &branchReturnNode{value: second}}}}
		before := g.Fingerprint()
		mutate(g.program)
		if g.Fingerprint() == before {
			t.Fatal("mutated branch program retained fingerprint")
		}
	}
}
