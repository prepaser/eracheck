package source

import (
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestDeclarationConstantsRestoreAfterFunction(t *testing.T) {
	texts := []string{
		"#DIM CONST N = 2", "@FIRST", "#DIM CONST N = 3", "#DIM CONST ONLY_FIRST = 4", "#DIM A, N", "@SECOND", "#DIM B, N", "#DIM C, ONLY_FIRST", "#DIM CONST N = 5", "#DIM D, N", "@THIRD", "#DIM E, N",
	}
	file := File{Identity: "TEST.ERH"}
	for i, text := range texts {
		file.Lines = append(file.Lines, Line{ID: uint64(i + 1), Line: uint32(i + 1), Text: text, Active: true})
	}
	got := map[string][]int{}
	for _, decl := range sourceDeclarationsWithPolicy(file, policy.DefaultNamePolicy()) {
		if decl.Kind == DeclarationArray {
			got[decl.Name] = decl.Dimensions
		}
	}
	for name, want := range map[string][]int{"A": {3}, "B": {2}, "D": {5}, "E": {2}} {
		if !slices.Equal(got[name], want) {
			t.Fatalf("%s dimensions = %v, want %v", name, got[name], want)
		}
	}
	if _, ok := got["C"]; ok {
		t.Fatal("local constant leaked to next function")
	}
}
