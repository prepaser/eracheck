package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
)

func TestVerifyAlignmentLineageRequiresAllPredecessors(t *testing.T) {
	for _, test := range []struct {
		statement string
		want      bool
	}{
		{"ALIGNMENT LEFT", true}, {"ALIGNMENT RIGHT", false}, {"CALL UNKNOWN", false},
		{"X = MUTATE()", false}, {"SIF MUTATE:0", false},
	} {
		witness := AlignmentLineageWitness{CFG: CFGCertificate{Nodes: []Node{
			{Source: "ALIGNMENT LEFT"}, {Source: "IF X"}, {Source: test.statement}, {Source: "ENDIF"},
			{Source: `IF CURRENTALIGN() == "LEFT"`}, {Source: "ENDIF"},
		}}, Node: 4, Value: String("LEFT")}
		if got := VerifyAlignmentLineage(witness); got != test.want {
			t.Errorf("%s: lineage=%v, want %v", test.statement, got, test.want)
		}
	}
}

func TestVerifyAlignmentLineageRejectsPreOriginUse(t *testing.T) {
	witness := AlignmentLineageWitness{CFG: CFGCertificate{Nodes: []Node{
		{Source: "PRINTL before"}, {Source: "PRINTL use"},
	}}, Node: 1, Value: String("LEFT")}
	if VerifyAlignmentLineage(witness) {
		t.Fatal("pre-origin alignment lineage accepted")
	}
}

func TestAlignmentBindingRequiresCurrentCFG(t *testing.T) {
	source := `IF CURRENTALIGN() == "LEFT"`
	witness := AlignmentLineageWitness{CFG: CFGCertificate{Nodes: []Node{
		{Source: "ALIGNMENT LEFT"}, {Source: source}, {Source: "ENDIF"},
	}}, Node: 1, Value: String("LEFT"), Statement: 7}
	capability, ok := VerifyAlignmentLineageCapability(witness)
	if !ok {
		t.Fatal("valid lineage rejected")
	}
	c := ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "CURRENTALIGN"}}, Root: 1,
		UseVerifierContracts: true, Source: "CURRENTALIGN()", EvaluationSources: evaluationTestSources{7: source}}
	if _, ok := BindAlignmentCapabilityForCFG(&c, capability, witness.CFG, 7); !ok {
		t.Fatal("current CFG rejected")
	}
	if _, ok := BindAlignmentCapabilityForCFG(&c, capability, CFGCertificate{}, 7); ok {
		t.Fatal("missing CFG accepted")
	}
	witness.CFG.Nodes[0].Source = "ALIGNMENT RIGHT"
	if _, ok := BindAlignmentCapabilityForCFG(&c, capability, witness.CFG, 7); ok {
		t.Fatal("stale capability accepted with changed CFG")
	}
}

func TestAlignmentReplayRequiresBoundSource(t *testing.T) {
	source := `IF CURRENTALIGN() == "LEFT"`
	witness := AlignmentLineageWitness{CFG: CFGCertificate{Nodes: []Node{
		{Source: "ALIGNMENT LEFT"}, {Source: source}, {Source: "ENDIF"},
	}}, Node: 1, Value: String("LEFT")}
	if _, ok := VerifyAlignmentLineageCapability(witness); !ok {
		t.Fatal("valid lineage rejected")
	}
	c := ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "CURRENTALIGN"}}, Root: 1,
		UseVerifierContracts: true, Source: "CURRENTALIGN()", EvaluationSources: evaluationTestSources{7: source}}
	witness.Statement = 7
	proof, ok := BindAlignment(&c, witness)
	if !ok {
		t.Fatal("alignment evidence was not issued")
	}
	c.Alignment, c.AlignmentNode = proof, uint32(witness.Node)
	if value, valid := Verify(c); !valid || value != String("LEFT") {
		t.Fatalf("bound replay=%+v/%v", value, valid)
	}
	c.EvaluationSources = evaluationTestSources{7: `IF CURRENTALIGN() == "RIGHT"`}
	if _, valid := Verify(c); valid {
		t.Fatal("capability was transplanted to a different statement")
	}
	c.EvaluationSources = nil
	if _, valid := Verify(c); valid {
		t.Fatal("missing source was accepted")
	}
}

func TestAuthenticatedAlignmentComparisonReplaysCallAndLiteral(t *testing.T) {
	source := `IF CURRENTALIGN() == "INVALID"`
	witness := AlignmentLineageWitness{CFG: CFGCertificate{Nodes: []Node{
		{Source: "ALIGNMENT LEFT"}, {Source: source}, {Source: "ENDIF"},
	}}, Node: 1, Value: String("LEFT")}
	if _, ok := VerifyAlignmentLineageCapability(witness); !ok {
		t.Fatal("valid lineage rejected")
	}
	certificate := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "CURRENTALIGN"},
			{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "INVALID"},
			{Kind: ExprBinary, Symbol: "==", Left: 1, Right: 2},
		},
		Root: 3, Source: `CURRENTALIGN() == "INVALID"`, Contracts: contracts.VerifierContracts,
		UseVerifierContracts: true, AlignmentNode: uint32(witness.Node), EvaluationSources: evaluationTestSources{7: source},
	}
	witness.Statement = 7
	proof, ok := BindAlignment(&certificate, witness)
	if !ok {
		t.Fatal("alignment evidence was not issued")
	}
	certificate.Alignment = proof
	if value, valid := Verify(certificate); !valid || value != Constant(0) {
		t.Fatalf("authenticated alignment comparison = %#v, %v", value, valid)
	}
	shadow := applicationCapability(t, SummaryFunction{
		Name: "CURRENTALIGN", Header: "@CURRENTALIGN", ReturnDirective: "#FUNCTIONS", StringReturn: true,
		CFG:         CFGCertificate{Nodes: []Node{{Source: "#FUNCTIONS"}, {Source: `RETURNF "INVALID"`}}},
		ClaimReturn: String("INVALID"), ClaimExpression: `"INVALID"`, ClaimPure: true, ClaimMayReturn: true,
	})
	certificate.Summaries = summaryApplicationFacts{"CURRENTALIGN": shadow}
	if _, valid := Verify(certificate); valid {
		t.Fatal("shadowed CURRENTALIGN was accepted as a builtin")
	}
	certificate.Summaries = nil
	certificate.Nodes[1].Provenance = SummaryProvenance
	if _, valid := Verify(certificate); valid {
		t.Fatal("summary call was accepted as CURRENTALIGN")
	}
	certificate.Nodes[1].Provenance = BuiltinProvenance
	certificate.Nodes[2].Provenance = MutableFactProvenance
	if _, valid := Verify(certificate); valid {
		t.Fatal("non-literal comparison operand was accepted")
	}
}
