package proof

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	proofloop "github.com/prepaser/eracheck/internal/proofkernel/loop"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func sourceDigest(source string) string {
	digest := sha256.Sum256([]byte(source))
	return hex.EncodeToString(digest[:])
}

func certifyRangeFixture(index pkexpr.ExprCertificate, claim proofloop.RangeWitness) (bool, proofloop.VerificationFailure) {
	lines := []proofsource.Line{{ID: 1, Text: "@MAIN", Active: true}, {ID: 2, Text: claim.Header, Active: true}}
	for i, text := range claim.Body {
		lines = append(lines, proofsource.Line{ID: uint64(i + 3), Text: text, Active: true})
	}
	lines = append(lines, proofsource.Line{ID: uint64(len(lines) + 1), Text: claim.Next, Active: true})
	source := proofloop.CompileSource("fixture", lines)
	scope, ok := source.Bind(source.Digest(), 2, 3)
	if !ok {
		return false, proofloop.VerificationFailure{Stage: "source", Reason: "for-source-scope-unverified"}
	}
	return scope.CertifiesIndexOutOfBounds(index, claim)
}

func TestProofRangeVerifierReportsTypedReasons(t *testing.T) {
	constant := func(value int) pkexpr.ExprCertificate {
		return pkexpr.ExprCertificate{Nodes: []pkexpr.ExprNode{{}, {Kind: pkexpr.ExprInteger, Value: pkvalue.Constant(value), Provenance: pkexpr.LiteralProvenance}}, Root: 1}
	}
	index := pkexpr.ExprCertificate{Nodes: []pkexpr.ExprNode{{},
		{Kind: pkexpr.ExprFact, Symbol: "I", Value: pkvalue.Interval(0, 1), Provenance: pkexpr.MutableFactProvenance, Auth: "range", Present: true},
		{Kind: pkexpr.ExprInteger, Value: pkvalue.Constant(1), Provenance: pkexpr.LiteralProvenance},
		{Kind: pkexpr.ExprBinary, Symbol: "+", Left: 1, Right: 2},
	}, Root: 3, Facts: proofFactMap{"I": {Value: pkvalue.Interval(0, 1), Auth: "range"}}}
	declaration := "#DIM VALUES,3"
	witness := proofloop.RangeWitness{Header: "FOR I, 0, 2", Next: "NEXT", IndexSource: "I + 1", Counter: "I", Start: constant(0), End: constant(2), Step: constant(1), Body: []string{"VALUES:(I + 1) = 0"}, Array: proofsource.ArrayDeclarationWitness{Source: declaration, File: "MAIN.ERB", Line: 1, Name: "VALUES", Dimension: 1, Size: 3, Digest: sourceDigest(declaration)}}
	if ok, failure := certifyRangeFixture(index, witness); ok || failure.Reason != "for-range-within-array" {
		t.Fatalf("expected typed safe-range rejection, got ok=%v stage=%q reason=%q", ok, failure.Stage, failure.Reason)
	}
	witness.IndexSource = "I - 1"
	if ok, failure := certifyRangeFixture(index, witness); ok || failure.Reason != "index-source-mismatch" {
		t.Fatalf("expected typed source rejection, got ok=%v stage=%q reason=%q", ok, failure.Stage, failure.Reason)
	}
	witness.IndexSource = "I + 1"
	witness.Array.Digest = ""
	if ok, failure := certifyRangeFixture(index, witness); ok || failure.Reason != "array-declaration-unverified" {
		t.Fatalf("missing declaration: %v %+v", ok, failure)
	}
	witness.Array.Digest = sourceDigest(declaration)
	witness.Body = []string{"IF FLAG", "VALUES:(I + 1) = 0", "ENDIF"}
	if ok, failure := certifyRangeFixture(index, witness); ok || failure.Reason != "for-body-unverified" {
		t.Fatalf("conditional loop access: %v %+v", ok, failure)
	}
}

func TestProofConstantGuardCertification(t *testing.T) {
	constant := func(value int) pkexpr.ExprCertificate {
		return pkexpr.ExprCertificate{Nodes: []pkexpr.ExprNode{{}, {Kind: pkexpr.ExprInteger, Value: pkvalue.Constant(value), Provenance: pkexpr.LiteralProvenance}}, Root: 1}
	}
	source := "#DIM CONST FLAG = 0"
	evidence := []proofsource.ConstDeclarationEvidence{{Identity: "config.erh:1", Source: source, SHA256: sourceDigest(source), Name: "FLAG", Value: 0}}
	flag := pkexpr.ExprCertificate{Nodes: []pkexpr.ExprNode{{}, {Kind: pkexpr.ExprFact, Symbol: "FLAG", Value: pkvalue.Constant(0), Provenance: pkexpr.MutableFactProvenance, Present: true, Auth: "constant"}}, Root: 1, Facts: proofFactMap{"FLAG": {Value: pkvalue.Constant(0), Auth: "constant"}}}
	certificate := graph.CFGCertificate{Nodes: []graph.Node{{Source: "IF 0", Condition: constant(0)}, {Source: "IF FLAG", Condition: flag}, {Source: "PRINTL nested"}, {Source: "ENDIF"}, {Source: "ENDIF"}}}
	witness := pkclaims.ConstDisabledRegion{Conditions: []int{1}, Nodes: []int{2}}
	if ok, failure := pkclaims.CertifiesConstDisabledRegionWithFailure(certificate, evidence, witness); ok || failure.Reason != "condition-unreachable" || failure.Node != 1 {
		t.Fatalf("already unreachable guard: %v %+v", ok, failure)
	}
	certificate.Nodes[0] = graph.Node{Source: "IF 1", Condition: constant(1)}
	if ok, failure := pkclaims.CertifiesConstDisabledRegionWithFailure(certificate, evidence, witness); !ok {
		t.Fatalf("reachable constant guard rejected: %+v", failure)
	}
}

func TestProofUncertifiedFormKeepsCatch(t *testing.T) {
	certificate := graph.CFGCertificate{Nodes: []graph.Node{{Source: "TRYCCALLFORM %TARGET%(0)"}, {Source: "CATCH"}, {Source: "RETURN 0"}, {Source: "ENDCATCH"}}, Available: map[string]bool{"F": true}}
	reachable := pksummary.Reachable(certificate)
	if ok, failure := verifyProofClaimWithFailure(proofClaim{kind: flowreport.ProofUnreachable, index: 2, verifiedReachable: reachable}); ok || failure.reason != "node-reachable" {
		t.Fatalf("unbound FORM target: %v %+v", ok, failure)
	}
	certificate.Nodes[0].Source = "TRYCCALLFORM F(0)"
	if pksummary.Reachable(certificate)[2] {
		t.Fatal("source-authenticated literal FORM target retained CATCH")
	}
	certificate.Nodes[0].Source = "TRYCCALL F(0)"
	if pksummary.Reachable(certificate)[2] {
		t.Fatal("authenticated static target retained CATCH")
	}
}

type proofFactMap map[string]pkexpr.Fact

func (facts proofFactMap) Lookup(name string) (pkexpr.Fact, bool) {
	fact, ok := facts[name]
	return fact, ok
}
