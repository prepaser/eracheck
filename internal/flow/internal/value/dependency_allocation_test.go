package value

import "testing"

func TestDependencyJoinFastPathsDoNotAllocate(t *testing.T) {
	for name, run := range map[string]func(){
		"single": func() { _ = MergeDependencies("VALUE") },
		"same":   func() { _ = MergeDependencies("VALUE", "VALUE") },
		"empty":  func() { _ = MergeDependencies("", "VALUE") },
	} {
		if got := testing.AllocsPerRun(1000, run); got != 0 {
			t.Fatalf("%s dependency join allocated %.2f times", name, got)
		}
	}
	value := Constant(1)
	if got := testing.AllocsPerRun(1000, func() {
		_ = WithAbstractDependency(value, AbstractSymbolProof, "VALUE")
	}); got != 0 {
		t.Fatalf("single dependency attachment allocated %.2f times", got)
	}
}
