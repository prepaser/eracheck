package application

import (
	"testing"

	pkvalueowner "github.com/prepaser/eracheck/internal/proofkernel/value"

	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	engine "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestSummaryRefBranchEligibilityReachesCapability(t *testing.T) {
	function := engine.SummaryFunction{
		Name: "F", DefinitionIdentity: "f.ERB:1", Header: "@F(OUT, CHOICE)", ReturnDirective: "#FUNCTION",
		Parameters: []string{"OUT", "CHOICE"}, ParameterTargets: []string{"OUT:0", "CHOICE:0"},
		RefParameters: []bool{true, false}, Declarations: []string{"#DIM REF OUT", "#DIM CHOICE"},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "IF CHOICE"}, {Source: "RETURNF OUT:1"}, {Source: "ELSE"},
			{Source: "RETURNF OUT:1"}, {Source: "ENDIF"},
		}},
		ClaimExpression: "OUT:1", ClaimDependencies: []uint64{1}, ClaimPure: true,
		ClaimMayReturn: true, RequestCapability: true, RequestBranchReturn: true,
	}
	verification := engine.VerifySummaryClaims([]engine.SummaryFunction{function}, nil)[function.Name]
	if !verification.Capability.Valid() {
		t.Fatal("branched REF summary did not issue a capability")
	}
	declaration := "#DIM USER_TABLE,2"
	fact := expr.Fact{Value: pkvalueowner.Constant(7), Auth: "USER_TABLE:1 assignment"}
	witness := SummaryActualWitness{
		Expression: "F(USER_TABLE,1)",
		Site: CallSiteWitness{Source: "CALL F(USER_TABLE,1)", Command: "CALL", Target: "F", Actuals: []CallSiteActual{
			{Kind: CallSiteActualName, Name: "USER_TABLE"}, {Kind: CallSiteActualInvalid},
		}},
		Declarations: map[int]proofsource.ArrayDeclarationWitness{0: {Source: declaration, File: "main.erb", Line: 1, Name: "USER_TABLE", Size: 2, Dimension: 1, Digest: engine.LineageSourceDigest(declaration)}},
		Facts:        map[string]expr.Fact{"$ARRAY:USER_TABLE:1": fact},
	}
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{}, {Kind: expr.ExprFact, Provenance: expr.MutableFactProvenance, Symbol: "USER_TABLE"}, {Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: pkvalueowner.Constant(1)}, {Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "F", Count: 2}},
		Args:  []uint32{1, 2}, Root: 3, Source: "F(USER_TABLE,1)", Facts: factMap{"$ARRAY:USER_TABLE:1": fact},
		Summaries: summaryApplicationFacts{"F": {Capability: verification.Capability, Revision: verification.Capability.SourceRevision()}},
	}
	bindSummaryApplication(t, &certificate, 3, witness)
	bindTestEvaluation(t, &certificate, "RETURNF F(USER_TABLE,1)")
	value, ok := expr.Verify(certificate)
	if !ok || value != pkvalueowner.Constant(7) {
		t.Fatalf("certified REF return = %v/%t, want 7/true", value, ok)
	}
}
