package certificate

import (
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRuntimeSummaryArrayDeclarationsPreserveNumericRankTwoDimensions(t *testing.T) {
	evidence := func(source string) []model.DeclarationEvidence {
		return []model.DeclarationEvidence{{At: model.Location{File: "vars.erh", Line: 1}, Source: source}}
	}
	semantic := model.SemanticResult{
		Functions: []model.FunctionSymbol{{Name: "MAIN"}},
		Globals:   []model.GlobalSymbol{{Name: "GLOBAL_GRID", Known: true, Count: 1, Dimensions: []int{2, 3}, Evidence: evidence("#DIM GLOBAL GLOBAL_GRID,2,3")}},
		Variables: []model.VariableSymbol{{Name: "LOCAL_GRID", Function: "MAIN", Scope: model.VariableLocal, Count: 1, Dimensions: []int{2, 3}, Evidence: evidence("#DIM LOCAL_GRID,2,3")}},
	}
	context := newRuntimeProofContext(model.IRReader{}, nil, semantic, model.LoaderFacts{})
	for _, test := range []struct {
		owner, name string
	}{
		{"", "GLOBAL_GRID"}, {"MAIN", "LOCAL_GRID"},
	} {
		witness, ok := context.SummaryArrayDeclaration(test.owner, test.name)
		if !ok || witness.Dimension != 2 || witness.Size != 2 || len(witness.Dimensions) != 2 || witness.Dimensions[0] != 2 || witness.Dimensions[1] != 3 {
			t.Fatalf("%s/%s: witness=%+v, ok=%v", test.owner, test.name, witness, ok)
		}
		if !proofsource.CertifiesSummaryArrayDeclarationWithPolicy(witness) {
			t.Fatalf("%s/%s: rank-two declaration was not independently certified", test.owner, test.name)
		}
	}
}
