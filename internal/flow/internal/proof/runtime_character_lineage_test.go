package proof

import (
	"testing"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestSourceCharacterLineageRejectsMissingSelector(t *testing.T) {
	semantic := model.SemanticResult{Globals: []model.GlobalSymbol{{
		Name: "USER_VALUES", Count: 1, Dimensions: []int{2},
		Evidence: []model.DeclarationEvidence{{At: model.Location{File: "vars.erh", Line: 1}, Source: "#DIM CHARADATA USER_VALUES,2"}},
	}}}
	proof := flowcertificate.NewRuntimeProofContextWithPolicy(model.IRReader{}, nil, semantic, model.LoaderFacts{}, pkpolicy.NamePolicy{})
	verifier := runtimeFactLineageVerifier{proof: proof, nodes: []flowcfg.Node{cfgPrivateProofNode("IF USER_VALUES:0")}}
	for _, fact := range []string{"USER_VALUES", "$ARRAY:USER_VALUES:0"} {
		if verifier.VerifyOrigin(0, fact, constant(1)) {
			t.Fatalf("implicit character identity was certified: %s", fact)
		}
	}
}
