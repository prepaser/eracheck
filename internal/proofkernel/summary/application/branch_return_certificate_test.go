package application

import (
	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	engine "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func branchRefCertificate(t *testing.T, selected string) (expr.ExprCertificate, SummaryActualWitness) {
	t.Helper()
	certificate, witness := branchRefUnboundCertificate(t, selected)
	if selected != "OUT:9" {
		bindSummaryApplication(t, &certificate, 3, witness)
	}
	return certificate, witness
}

func branchRefUnboundCertificate(t *testing.T, selected string) (expr.ExprCertificate, SummaryActualWitness) {
	t.Helper()
	function := branchRefFunction(1, selected)
	function.CFG.Nodes[3].Source = "RETURNF OUT:1"
	function.RequestCapability = true
	bundle := applicationCapability(t, function)
	declaration := "#DIM TABLE,2"
	fact := expr.Fact{Value: value2.Constant(7), Auth: "TABLE:0 assignment"}
	witness := SummaryActualWitness{
		Expression:   "F(TABLE,0)",
		Site:         CallSiteWitness{Source: "CALL F(TABLE,0)", Command: "CALL", Target: "F", Actuals: []CallSiteActual{{Kind: CallSiteActualName, Name: "TABLE"}, {Kind: CallSiteActualInvalid}}},
		Declarations: map[int]proofsource.ArrayDeclarationWitness{0: {Source: declaration, File: "main.erb", Line: 1, Name: "TABLE", Size: 2, Dimension: 1, Digest: evidence.DigestText(declaration)}},
		Facts:        map[string]expr.Fact{"$ARRAY:TABLE:0": fact},
	}
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{}, {Kind: expr.ExprFact, Provenance: expr.MutableFactProvenance, Symbol: "TABLE"}, {Kind: expr.ExprInteger, Provenance: expr.LiteralProvenance, Value: value2.Constant(0)}, {Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "F", Count: 2}},
		Args:  []uint32{1, 2}, Root: 3, Source: "F(TABLE,0)", Facts: factMap{"$ARRAY:TABLE:0": fact},
		Summaries: summaryApplicationFacts{"F": bundle},
	}
	certificate.EvaluationSources = evaluationTestSources{1: "IF F(TABLE,0)"}
	evaluation, ok := expr.BindStatementEvaluation(certificate, 1)
	if !ok {
		t.Fatal("could not bind branch evaluation")
	}
	witness.Evaluation = &evaluation
	return certificate, witness
}

func issueBranchRefApplication(c expr.ExprCertificate, witness SummaryActualWitness) bool {
	_, ok := IssueSummaryApplicationProof(SummaryApplicationContext{
		Certificate: c, Summaries: c.Summaries.(summaryApplicationFacts),
		Witnesses: map[uint32]SummaryActualWitness{3: witness},
	}, 3, "F", []value2.Value{value2.Unknown(), value2.Constant(0)})
	return ok
}

func TestBranchRefCertificateAuthenticatesSelectedFact(t *testing.T) {
	c, _ := branchRefCertificate(t, "OUT:0")
	if value, ok := expr.Verify(c); !ok || value != value2.Constant(7) {
		t.Fatalf("selected return=%v/%v", value, ok)
	}
	for _, name := range []string{"value", "min", "max", "auth", "key", "declaration", "evaluation", "capability", "unselected"} {
		t.Run(name, func(t *testing.T) {
			c, w := branchRefCertificate(t, "OUT:0")
			fact := w.Facts["$ARRAY:TABLE:0"]
			switch name {
			case "value":
				fact.Value = value2.Constant(8)
				w.Facts["$ARRAY:TABLE:0"] = fact
			case "min":
				fact.Value = value2.Constant(value2.MinInt())
				w.Facts["$ARRAY:TABLE:0"] = fact
			case "max":
				fact.Value = value2.Constant(value2.MaxInt())
				w.Facts["$ARRAY:TABLE:0"] = fact
			case "auth":
				fact.Auth = "forged"
				w.Facts["$ARRAY:TABLE:0"] = fact
			case "key":
				delete(w.Facts, "$ARRAY:TABLE:0")
				w.Facts["$ARRAY:TABLE:1"] = fact
			case "declaration":
				d := w.Declarations[0]
				d.Digest = "forged"
				w.Declarations[0] = d
			case "evaluation":
				w.Evaluation = nil
			case "capability":
				b := c.Summaries.(summaryApplicationFacts)["F"]
				b.Revision.Identity = "forged"
				c.Summaries = summaryApplicationFacts{"F": b}
			case "unselected":
				w.Facts["$ARRAY:TABLE:1"] = expr.Fact{Value: value2.Constant(9), Auth: "unverified"}
			}
			switch name {
			case "value", "min", "max", "auth":
				c.Facts = factMap{"$ARRAY:TABLE:0": fact}
			case "key":
				c.Facts = factMap{"$ARRAY:TABLE:1": fact}
			case "declaration", "evaluation":
				if issueBranchRefApplication(c, w) {
					t.Fatalf("%s mutation received application evidence", name)
				}
				return
			}
			value, ok := expr.Verify(c)
			if name == "unselected" {
				if !ok || value != value2.Constant(7) {
					t.Fatal("unselected fact affected return")
				}
				return
			}
			if ok {
				t.Fatalf("%s mutation accepted: %v", name, value)
			}
		})
	}
}

func TestBranchRefCertificateRejectsOutOfBoundsFact(t *testing.T) {
	c, w := branchRefCertificate(t, "OUT:9")
	fact := expr.Fact{Value: value2.Constant(7), Auth: "forged outside fact"}
	w.Facts = map[string]expr.Fact{"$ARRAY:TABLE:9": fact}
	c.Facts = factMap{"$ARRAY:TABLE:9": fact}
	if issueBranchRefApplication(c, w) {
		t.Fatal("outside fact received application evidence")
	}
	if value, ok := expr.Verify(c); ok {
		t.Fatalf("outside fact accepted: %v", value)
	}
}

func branchRefFunction(rank int, returnSource string) engine.SummaryFunction {
	declaration := "#DIM REF OUT"
	if rank == 1 {
		declaration += ",0"
	} else {
		declaration += ",0,0"
	}
	return engine.SummaryFunction{
		Name: "F", Header: "@F(OUT, CHOICE)",
		Parameters: []string{"OUT", "CHOICE"}, ParameterTargets: []string{"OUT:0", "CHOICE:0"},
		RefParameters: []bool{true, false}, Declarations: []string{declaration, "#DIM CHOICE"},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "IF CHOICE == 0"}, {Source: "RETURNF " + returnSource},
			{Source: "ELSE"}, {Source: "RETURNF " + returnSource}, {Source: "ENDIF"},
		}}, ReturnDirective: "#FUNCTION", RequestBranchReturn: true,
	}
}

func branchDefaultFunction(header string, parameters []string, body []string) engine.SummaryFunction {
	declarations := make([]string, 0, len(parameters))
	for _, parameter := range parameters {
		declarations = append(declarations, "#DIM "+parameter)
	}
	nodes := []graph.Node{{Source: "#FUNCTION"}}
	for _, source := range body {
		nodes = append(nodes, graph.Node{Source: source})
	}
	return engine.SummaryFunction{
		Name: "F", Header: header, Parameters: parameters,
		RefParameters: make([]bool, len(parameters)), Declarations: declarations,
		ReturnDirective: "#FUNCTION", RequestBranchReturn: true, RequestCapability: true,
		CFG: graph.CFGCertificate{Nodes: nodes},
	}
}

func TestSummaryApplicationUsesAuthenticatedBranchDefaults(t *testing.T) {
	function := branchDefaultFunction("@F(VALUE = 3)", []string{"VALUE"}, []string{
		"IF VALUE == 3", "RETURNF 7", "ELSE", "RETURNF 0", "ENDIF",
	})
	bundle := engine.SummaryCallCapability{Capability: engine.VerifySummaryClaims([]engine.SummaryFunction{function}, nil)["F"].Capability}
	bundle.Revision = bundle.Capability.SourceRevision()
	certificate := expr.ExprCertificate{
		Nodes: []expr.ExprNode{{}, {Kind: expr.ExprCall, Provenance: expr.SummaryProvenance, Symbol: "F"}},
		Root:  1, Source: "F()", Summaries: summaryApplicationFacts{"F": bundle},
	}
	if !BindApplications(&certificate, certificate.Summaries.(summaryApplicationFacts), nil) {
		t.Fatal("could not bind branch-return application")
	}
	if value, ok := expr.Verify(certificate); !ok || value != value2.Constant(7) {
		t.Fatalf("defaulted branch application = %v/%v, want 7/true", value, ok)
	}
	certificate.Source = "F(4)"
	if _, ok := expr.Verify(certificate); ok {
		t.Fatal("source arity mutation was accepted")
	}
}
