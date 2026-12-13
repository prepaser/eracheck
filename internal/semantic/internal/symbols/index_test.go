package symbols

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestIndexSeparatesFunctionScopes(t *testing.T) {
	index := New(NewPolicy(model.RuntimeSettings{Engine: "emuera-em"}))
	index.AddVariable(model.VariableSymbol{Name: "ARG", Function: "MAIN", Scope: model.VariableParameter, At: model.Location{File: "a.erb"}})
	index.AddVariable(model.VariableSymbol{Name: "ARG", Function: "MAIN", Scope: model.VariableParameter, At: model.Location{File: "b.erb"}})
	if _, status := index.Variable("MAIN", "a.erb", "ARG"); status != LookupKnown {
		t.Fatalf("first scope status = %v", status)
	}
	if _, status := index.Variable("MAIN", "missing.erb", "ARG"); status != LookupAbsent {
		t.Fatalf("missing scope status = %v", status)
	}
	index.MarkConditionalLocal("MAIN", "ARG")
	if _, status := index.Variable("MAIN", "a.erb", "ARG"); status != LookupUnknown {
		t.Fatalf("conditional scope status = %v", status)
	}
}

func TestIndexKeepsCaseCollisionDefinitionsForUnknownPolicy(t *testing.T) {
	index := New(NewPolicy(model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriUnknown}))
	first := index.AddFunction(model.FunctionSymbol{Name: "sign"})
	second := index.AddFunction(model.FunctionSymbol{Name: "SIGN"})
	if first != 0 || second != 1 || len(index.Functions()) != 2 {
		t.Fatalf("case-collision registration = %d/%d, functions=%d", first, second, len(index.Functions()))
	}
	if _, ok := index.Function("SIGN"); ok {
		t.Fatal("case collision was resolved as a unique function")
	}
}

func TestFirstVariableRetainsSourceOrderAndUpdates(t *testing.T) {
	index := New(NewPolicy(model.RuntimeSettings{Engine: "emuera-em"}))
	first := model.VariableSymbol{Name: "ARG", Function: "MAIN", Scope: model.VariableParameter, At: model.Location{File: "a.erb"}}
	second := model.VariableSymbol{Name: "ARG", Function: "MAIN", Scope: model.VariableParameter, At: model.Location{File: "b.erb"}}
	index.AddVariable(first)
	index.AddVariable(second)
	if got, ok := index.FirstVariable("MAIN", "", "ARG"); !ok || got.At.File != "a.erb" {
		t.Fatalf("first variable = %#v, found=%v", got, ok)
	}
	if got, ok := index.FirstVariable("MAIN", "b.erb", "ARG"); !ok || got.At.File != "b.erb" {
		t.Fatalf("selected variable = %#v, found=%v", got, ok)
	}
	first.TypeKnown = true
	index.SetVariable(0, first)
	if got, ok := index.FirstVariable("MAIN", "", "ARG"); !ok || !got.TypeKnown {
		t.Fatalf("updated variable = %#v, found=%v", got, ok)
	}
	first.Name = "OTHER"
	index.SetVariable(0, first)
	if got, ok := index.FirstVariable("MAIN", "", "ARG"); !ok || got.At.File != "b.erb" {
		t.Fatalf("remaining variable = %#v, found=%v", got, ok)
	}
}
