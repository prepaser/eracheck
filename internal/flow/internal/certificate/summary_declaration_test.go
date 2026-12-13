package certificate

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestSummaryArrayDeclarationsRespectScopeAndAmbiguity(t *testing.T) {
	evidence := func(source string) []model.DeclarationEvidence {
		return []model.DeclarationEvidence{{At: model.Location{File: "vars.erh", Line: 1}, Source: source}}
	}
	semantics := model.SemanticResult{
		Functions: []model.FunctionSymbol{{Name: "MAIN"}, {Name: "OTHER"}, {Name: "DUP"}, {Name: "DUP"}, {Name: "UNKNOWN", Ambiguous: true}},
		Globals: []model.GlobalSymbol{
			{Name: "A", Known: true, Count: 1, Dimensions: []int{3}, Evidence: evidence("#DIM GLOBAL A,3")},
			{Name: "B", Known: true, Count: 1, Dimensions: []int{3}, Evidence: evidence("#DIM GLOBAL B,3")},
			{Name: "BAD", Known: true, Count: 1, Dimensions: []int{4}, Evidence: evidence("#DIM GLOBAL BAD,3")},
		},
		Variables: []model.VariableSymbol{
			{Name: "A", Function: "MAIN", Scope: model.VariableLocal, Count: 1, Ref: true, Dimensions: []int{3}, Evidence: evidence("#DIM REF A")},
			{Name: "B", Function: "MAIN", Scope: model.VariableLocal, Count: 2, Dimensions: []int{3}},
			{Name: "A", Function: "OTHER", Scope: model.VariableLocal, Count: 1, Dimensions: []int{1}, Evidence: evidence("#DIM A,1")},
		},
	}
	context := newRuntimeProofContext(model.IRReader{}, nil, semantics, model.LoaderFacts{})
	for _, test := range []struct {
		owner, name string
		size        int
	}{
		{"MAIN", "A", 0}, {"MAIN", "B", 0}, {"OTHER", "A", 1},
		{"OTHER", "B", 3}, {"OTHER", "BAD", 0}, {"DUP", "B", 0},
		{"UNKNOWN", "B", 0}, {"MISSING", "B", 0},
	} {
		got, valid := context.SummaryArrayDeclaration(test.owner, test.name)
		if valid != (test.size > 0) || valid && got.Size != test.size {
			t.Fatalf("%s/%s: %+v, %v", test.owner, test.name, got, valid)
		}
	}
	var missing *SourceAuthorities
	if _, valid := missing.SummaryArrayDeclaration("MAIN", "A"); valid {
		t.Fatal("nil context certified declaration")
	}
}

func TestStringArrayConstructionDeclaration(t *testing.T) {
	evidence := func(source string) []model.DeclarationEvidence {
		return []model.DeclarationEvidence{{At: model.Location{File: "vars.erh", Line: 1}, Source: source}}
	}
	semantic := model.SemanticResult{
		Functions: []model.FunctionSymbol{{Name: "MAIN"}},
		Variables: []model.VariableSymbol{
			{Name: "S", Function: "MAIN", Scope: model.VariableLocal, Count: 1, String: true, Dimensions: []int{2, 3, 4}, Evidence: evidence("#DIMS S,2,3,4")},
			{Name: "R", Function: "MAIN", Scope: model.VariableLocal, Count: 1, String: true, Ref: true, Dimensions: []int{2}, Evidence: evidence("#DIMS REF R,2")},
			{Name: "BAD", Function: "MAIN", Scope: model.VariableLocal, Count: 1, String: true, Dimensions: []int{2}, Evidence: evidence("#DIM BAD,2")},
		},
	}
	context := newRuntimeProofContext(model.IRReader{}, nil, semantic, model.LoaderFacts{})
	witness, ok := context.SummaryArrayDeclaration("MAIN", "S")
	if !ok || !witness.String || witness.Dimension != 3 {
		t.Fatalf("string array declaration = %+v, %v", witness, ok)
	}
	for _, name := range []string{"R", "BAD"} {
		if _, ok := context.SummaryArrayDeclaration("MAIN", name); ok {
			t.Fatalf("invalid string declaration %s was accepted", name)
		}
	}
}
