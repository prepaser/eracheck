package check

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCommandVariableSizeBoundUsesAuthoritativeFacts(t *testing.T) {
	checker := &Checker{loader: model.LoaderFacts{
		VariableSizes: map[string][]int{"SELECTCOM": {100}},
		VariableSizeFacts: model.VariableSizeFacts{
			Bounds:  map[string][]int{"SELECTCOM": {5000}},
			Unknown: map[string]bool{"RESULT": true},
		},
	}}
	command := commandCheck{a: checker}
	if got, ok := command.variableSizeBound("SELECTCOM"); !ok || got != 5000 {
		t.Fatalf("authoritative bound = %d, %v", got, ok)
	}
	if _, ok := command.variableSizeBound("RESULT"); ok {
		t.Fatal("ambiguous bound was treated as known")
	}

	checker.loader.VariableSizeFacts = model.VariableSizeFacts{Forbidden: map[string]bool{"SELECTCOM": true}}
	if got, ok := command.variableSizeBound("SELECTCOM"); !ok || got != 0 {
		t.Fatalf("forbidden bound = %d, %v", got, ok)
	}
	checker.loader.VariableSizes = map[string][]int{"SELECTCOM": {100}}
	checker.loader.VariableSizeFacts = model.VariableSizeFacts{}
	if _, ok := command.variableSizeBound("SELECTCOM"); ok {
		t.Fatal("legacy raw size was used without authoritative facts")
	}
}
