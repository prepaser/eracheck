package proof

import (
	"testing"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	"github.com/prepaser/eracheck/internal/model"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestArrayCopyLineageRejectsDestinationAliasWithoutTransfer(t *testing.T) {
	const source = `ARRAYCOPY "USER_B", "USER_A"`
	node := cfgPrivateProofNode(source)
	ir := flowcfg.CfgNodeIR(node)
	builder := model.NewIRBuilder([]string{source})
	builder.AddStatement(model.StatementRecord{Text: builder.SourceText(1, 0, uint32(len(source)))})
	policy := pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchFold, Functions: pkpolicy.NameMatchFold, Labels: pkpolicy.NameMatchFold, Configured: true}
	var globals []model.GlobalSymbol
	for _, name := range []string{"USER_A", "USER_B"} {
		globals = append(globals, model.GlobalSymbol{
			Name: name, Known: true, Count: 1, Dimensions: []int{3},
			Evidence: []model.DeclarationEvidence{{Source: "#DIM " + name + ",3"}},
		})
	}
	authority := flowcertificate.NewRuntimeProofContextWithPolicy(builder.Reader(), nil, model.SemanticResult{Globals: globals}, model.LoaderFacts{}, policy)
	verifier := runtimeFactLineageVerifier{proof: authority, nodes: []flowcfg.Node{node}}
	for _, test := range []struct {
		fact     string
		preserve bool
	}{{"USER_A", false}, {"OTHER", true}} {
		witness := verifier.RuntimeFactStatementPreserveTransition(0, node, ir, test.fact)
		result := pklineage.VerifyRuntimeStatementPreservation(witness)
		if result.Certified != test.preserve || !test.preserve && result.Failure != pklineage.RuntimeFactLineageMutationConflict {
			t.Fatalf("%s preservation witness = %#v", test.fact, result)
		}
		if got := verifier.EvaluatedStatementPreserves(0, node, ir, test.fact); got != test.preserve {
			t.Fatalf("%s preservation shortcut = %v, want %v", test.fact, got, test.preserve)
		}
	}
}
