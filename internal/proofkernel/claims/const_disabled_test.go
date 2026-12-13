package claims

import (
	"crypto/sha256"
	"fmt"
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

const (
	testFlagIdentity  = "config.erh:1"
	testFlagSource    = "#DIM CONST FLAG = 0"
	testOtherIdentity = "config.erh:2"
	testOtherSource   = "#DIM CONST OTHER = 0"
)

func constEvidence(identity, source, name string, value int) proofsource.ConstDeclarationEvidence {
	digest := sha256.Sum256([]byte(source))
	return proofsource.ConstDeclarationEvidence{
		Identity: identity,
		Source:   source,
		SHA256:   fmt.Sprintf("%x", digest),
		Name:     name,
		Value:    value,
	}
}

func constFactCertificate(name string, value int) ExprCertificate {
	return ExprCertificate{
		Nodes: []ExprNode{{}, {
			Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: name,
			Value: Constant(value), Auth: "state", Present: true,
		}},
		Root:  1,
		Facts: factMap{name: {Value: Constant(value), Auth: "state"}},
	}
}

func TestConstDeclarationAuthenticatesExactSourceAndValue(t *testing.T) {
	tests := []struct {
		source string
		name   string
		value  int
		valid  bool
	}{
		{"#DIM CONST FLAG", "FLAG", 0, true},
		{" #dim const flag = 1 + 2 * 3 ", "FLAG", 7, true},
		{`#DIM CONST MATCH = "a" == "a"`, "MATCH", 1, true},
		{"#DIMS CONST FLAG = 0", "FLAG", 0, false},
		{"#DIM FLAG CONST = 0", "FLAG", 0, false},
		{"#DIM CONST FLAG,2 = 0,0", "FLAG", 0, false},
		{"#DIM CONST FLAG =", "FLAG", 0, false},
		{"#DIM CONST FLAG = OTHER", "FLAG", 0, false},
		{"#DIM CONST FLAG = FUNC()", "FLAG", 0, false},
		{"#DIM CONST FLAG = TABLE:0", "FLAG", 0, false},
		{"#DIM CONST FLAG = 0 && OTHER", "FLAG", 0, false},
		{"#DIM CONST FLAG = 1 ? 2 # OTHER", "FLAG", 2, false},
		{"#DIM CONST CONST", "CONST", 0, false},
	}
	for i, test := range tests {
		evidence := constEvidence(fmt.Sprintf("file.erh:%d", i+1), test.source, test.name, test.value)
		if got := VerifyConstDeclaration(evidence); got != test.valid {
			t.Errorf("%q verification = %t, want %t", test.source, got, test.valid)
		}
	}
}

func TestConstDeclarationRejectsMutatedEvidence(t *testing.T) {
	original := constEvidence("config.erh:4", "#DIM CONST FLAG = 1 + 1", "FLAG", 2)
	mutations := []struct {
		name   string
		mutate func(*proofsource.ConstDeclarationEvidence)
	}{
		{"identity", func(e *proofsource.ConstDeclarationEvidence) { e.Identity = "" }},
		{"source", func(e *proofsource.ConstDeclarationEvidence) { e.Source = "#DIM CONST FLAG = 3" }},
		{"digest", func(e *proofsource.ConstDeclarationEvidence) { e.SHA256 = "00" + e.SHA256[2:] }},
		{"name", func(e *proofsource.ConstDeclarationEvidence) { e.Name = "OTHER" }},
		{"value", func(e *proofsource.ConstDeclarationEvidence) { e.Value++ }},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			evidence := original
			mutation.mutate(&evidence)
			if VerifyConstDeclaration(evidence) {
				t.Fatal("mutated evidence was accepted")
			}
		})
	}
}

func TestConstConditionRequiresExactDeclarationsAndCompleteSyntax(t *testing.T) {
	flag := constEvidence(testFlagIdentity, testFlagSource, "FLAG", 0)
	certificate := constFactCertificate("FLAG", 0)
	if value, ok := VerifyConstCondition("FLAG", certificate, []proofsource.ConstDeclarationEvidence{flag}); !ok || value != 0 {
		t.Fatalf("condition = %d, %t", value, ok)
	}

	tests := []struct {
		name   string
		source string
		mutate func(*ExprCertificate)
	}{
		{"value", "FLAG", func(c *ExprCertificate) { c.Nodes[1].Value = Constant(1) }},
		{"missing", "FLAG", func(c *ExprCertificate) { c.Nodes[1].Present = false }},
		{"summary provenance", "FLAG", func(c *ExprCertificate) { c.Nodes[1].Provenance = SummaryProvenance }},
		{"auth", "FLAG && FLAG", func(c *ExprCertificate) {
			c.Nodes = append(c.Nodes, ExprNode{
				Kind: ExprFact, Provenance: ImmutableFactProvenance, Symbol: "FLAG",
				Value: Constant(0), Auth: "other", Present: true,
			}, ExprNode{Kind: ExprBinary, Symbol: "&&", Left: 1, Right: 2})
			c.Root = 3
		}},
	}
	if _, ok := VerifyConstCondition("OTHER", certificate, []proofsource.ConstDeclarationEvidence{flag}); ok {
		t.Fatal("mismatched source was accepted")
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := certificate
			candidate.Nodes = append([]ExprNode(nil), certificate.Nodes...)
			test.mutate(&candidate)
			if _, ok := VerifyConstCondition(test.source, candidate, []proofsource.ConstDeclarationEvidence{flag}); ok {
				t.Fatal("mutated condition was accepted")
			}
		})
	}

	literal := literalCertificate(0)
	if _, ok := VerifyConstCondition("0", literal, []proofsource.ConstDeclarationEvidence{flag}); ok {
		t.Fatal("unused declaration was accepted")
	}
	other := constEvidence(testOtherIdentity, testOtherSource, "OTHER", 0)
	if _, ok := VerifyConstCondition("FLAG", certificate, []proofsource.ConstDeclarationEvidence{flag, other}); ok {
		t.Fatal("unused second declaration was accepted")
	}
}

func TestConstConditionRejectsDeadNonConstOperands(t *testing.T) {
	flag := constEvidence(testFlagIdentity, testFlagSource, "FLAG", 0)
	for _, test := range []struct {
		name   string
		source string
		node   ExprNode
	}{
		{"fact", "FLAG && OTHER", ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "OTHER", Value: Constant(1), Auth: "other", Present: true}},
		{"array", "FLAG && TABLE:0", ExprNode{Kind: ExprArray, Symbol: "TABLE", First: 0, Count: 1}},
		{"call", "FLAG && FUNC()", ExprNode{Kind: ExprCall, Symbol: "FUNC"}},
		{"substitution", "FLAG && 1", ExprNode{Kind: ExprSubstitution, Left: 3}},
	} {
		t.Run(test.name, func(t *testing.T) {
			certificate := ExprCertificate{
				Nodes: []ExprNode{
					{},
					{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "FLAG", Value: Constant(0), Auth: "flag", Present: true},
					test.node,
					{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
					{Kind: ExprBinary, Symbol: "&&", Left: 1, Right: 2},
				},
				Args: []uint32{3}, Root: 4,
			}
			if _, ok := VerifyConstCondition(test.source, certificate, []proofsource.ConstDeclarationEvidence{flag}); ok {
				t.Fatal("dead non-const operand was accepted")
			}
		})
	}
}

func TestConstDisabledRegionCertifiesMultipleConditionsAndFacts(t *testing.T) {
	a := constEvidence("config.erh:1", "#DIM CONST A = 0", "A", 0)
	b := constEvidence(testOtherIdentity, "#DIM CONST B", "B", 0)
	certificate := CFGCertificate{Nodes: []Node{
		{Source: "IF A", Condition: constFactCertificate("A", 0)},
		{Source: "PRINTL first"},
		{Source: "ELSEIF B", Condition: constFactCertificate("B", 0)},
		{Source: "PRINTL second"},
		{Source: "ELSE"},
		{Source: "PRINTL live"},
		{Source: "ENDIF"},
	}}
	witness := ConstDisabledRegion{Conditions: []int{0, 2}, Nodes: []int{1, 3}}
	verifier := CompileConstDisabledVerifier(certificate)
	if !verifier.Certifies([]proofsource.ConstDeclarationEvidence{a, b}, witness) || !CertifiesConstDisabledRegion(certificate, []proofsource.ConstDeclarationEvidence{a, b}, witness) {
		t.Fatal("CONST-disabled maximal region was not certified")
	}
	witness.Nodes = []int{1}
	if verifier.Certifies([]proofsource.ConstDeclarationEvidence{a, b}, witness) {
		t.Fatal("partial region was certified")
	}
	witness = ConstDisabledRegion{Conditions: []int{0}, Nodes: []int{1, 3}}
	if verifier.Certifies([]proofsource.ConstDeclarationEvidence{a, b}, witness) {
		t.Fatal("incomplete conditions were certified")
	}
}

func TestConstDisabledRegionRejectsDuplicateAndUnusedEvidence(t *testing.T) {
	flag := constEvidence(testFlagIdentity, testFlagSource, "FLAG", 0)
	certificate := CFGCertificate{Nodes: []Node{
		{Source: "SIF FLAG", Condition: constFactCertificate("FLAG", 0)},
		{Source: "PRINTL dead"},
		{Source: "PRINTL live"},
	}}
	witness := ConstDisabledRegion{Conditions: []int{0}, Nodes: []int{1}}
	if !CertifiesConstDisabledRegion(certificate, []proofsource.ConstDeclarationEvidence{flag}, witness) {
		t.Fatal("SIF region was not certified")
	}
	duplicateIdentity := constEvidence(flag.Identity, "#DIM CONST OTHER = 0", "OTHER", 0)
	duplicateName := constEvidence(testOtherIdentity, testFlagSource, "FLAG", 0)
	unused := constEvidence("config.erh:3", testOtherSource, "OTHER", 0)
	for _, evidence := range [][]proofsource.ConstDeclarationEvidence{
		{flag, duplicateIdentity}, {flag, duplicateName}, {flag, unused},
	} {
		if CertifiesConstDisabledRegion(certificate, evidence, witness) {
			t.Fatal("ambiguous or unused evidence was accepted")
		}
	}
}

func TestConstDisabledRegionFailureIdentifiesWitnessBoundary(t *testing.T) {
	flag := constEvidence(testFlagIdentity, testFlagSource, "FLAG", 0)
	certificate := CFGCertificate{Nodes: []Node{
		{Source: "IF FLAG", Condition: constFactCertificate("FLAG", 0)},
		{Source: "PRINTL dead"},
		{Source: "ENDIF"},
	}}
	if ok, failure := CertifiesConstDisabledRegionWithFailure(certificate, []proofsource.ConstDeclarationEvidence{flag}, ConstDisabledRegion{Conditions: []int{1}, Nodes: []int{1}}); ok || failure.Reason != "condition-unreachable" || failure.Node != 1 {
		t.Fatalf("unreachable condition = %v, %+v", ok, failure)
	}
	if ok, failure := CertifiesConstDisabledRegionWithFailure(certificate, nil, ConstDisabledRegion{Conditions: []int{0}, Nodes: []int{1}}); ok || failure.Reason != "const-declaration-unverified" {
		t.Fatalf("invalid evidence = %v, %+v", ok, failure)
	}
}

func TestConstDisabledRegionRejectsLabelEntry(t *testing.T) {
	flag := constEvidence(testFlagIdentity, testFlagSource, "FLAG", 0)
	route := constFactCertificate("ROUTE", 0)
	route.Facts = nil
	certificate := CFGCertificate{Nodes: []Node{
		{Source: "IF ROUTE", Condition: route},
		{Source: "GOTO DEAD"},
		{Source: "ENDIF"},
		{Source: "IF FLAG", Condition: constFactCertificate("FLAG", 0)},
		{Source: "$DEAD"},
		{Source: "PRINTL entered"},
		{Source: "ENDIF"},
	}}
	witness := ConstDisabledRegion{Conditions: []int{3}, Nodes: []int{5}}
	baseline := certificate
	baseline.Nodes = append([]Node(nil), certificate.Nodes...)
	baseline.Nodes[1].Source = "PRINTL route"
	if !CertifiesConstDisabledRegion(baseline, []proofsource.ConstDeclarationEvidence{flag}, witness) {
		t.Fatal("region without label entry was rejected")
	}
	if CertifiesConstDisabledRegion(certificate, []proofsource.ConstDeclarationEvidence{flag}, witness) {
		t.Fatal("region with a label entry was certified")
	}
}

func FuzzConstEvidenceAndRegionDoNotPanic(f *testing.F) {
	f.Add("#DIM CONST FLAG = 0", "FLAG", 0, []byte{0, 1})
	f.Add("#DIM CONST FLAG", "FLAG", 0, []byte{255})
	f.Fuzz(func(t *testing.T, source, name string, value int, raw []byte) {
		evidence := constEvidence("fuzz.erh:1", source, name, value)
		VerifyConstDeclaration(evidence)
		certificate := CFGCertificate{Nodes: []Node{
			{Source: "SIF FLAG", Condition: constFactCertificate("FLAG", 0)},
			{Source: "PRINTL dead"},
		}}
		indexes := make([]int, len(raw))
		for i, b := range raw {
			indexes[i] = int(int8(b))
		}
		CertifiesConstDisabledRegion(certificate, []proofsource.ConstDeclarationEvidence{evidence}, ConstDisabledRegion{
			Conditions: indexes, Nodes: indexes,
		})
	})
}
