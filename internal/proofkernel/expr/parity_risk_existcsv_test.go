package expr

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

type riskExistCSVFacts struct {
	capability ExistCSVCapability
	valid      bool
	values     map[string]Fact
}

func (r riskExistCSVFacts) Lookup(name string) (Fact, bool) {
	fact, ok := r.values[name]
	return fact, ok
}

func (r riskExistCSVFacts) LookupExistCSV() (ExistCSVCapability, bool) {
	return r.capability, r.valid
}

func riskExistCSVCertificate(facts FactReader) ExprCertificate {
	return ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}, {Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "EXISTCSV", Count: 2}},
		Args:  []uint32{1, 2}, Root: 3, Source: "EXISTCSV(1,1)", Facts: facts, Profile: EngineEmueraEM, UseVerifierContracts: true,
	}
}

func riskExistCSVTestCatalog(spEnabled bool) source.CharacterCatalog {
	mode := source.CharacterSPDisabled
	if spEnabled {
		mode = source.CharacterSPEnabled
	}
	return source.CharacterCatalog{
		Sources: []source.CharacterCatalogSource{
			riskExistCSVTestSource("NO,1\nCFLAG,0,0\n"),
			riskExistCSVTestSource("NO,2\nCFLAG,0,1\n"),
		},
		Complete: true, SPCharacters: mode,
	}
}

func riskExistCSVTestSource(text string) source.CharacterCatalogSource {
	digest := sha256.Sum256([]byte(text))
	return source.CharacterCatalogSource{Identity: "CSV/Chara" + hex.EncodeToString(digest[:4]) + ".csv", Source: text, SHA256: hex.EncodeToString(digest[:])}
}

func TestRiskCoverageExistCSVReplayRequiresAuthenticatedLiteralInputs(t *testing.T) {
	capability, ok := source.IssueExistCSVCapability(riskExistCSVTestCatalog(true))
	if !ok {
		t.Fatal("valid EXISTCSV catalog was not issued")
	}
	certificate := riskExistCSVCertificate(riskExistCSVFacts{capability: capability, valid: true})
	normal := certificate
	normal.Nodes = append([]ExprNode(nil), certificate.Nodes...)
	normal.Nodes[normal.Root].Count = 1
	normal.Args = normal.Args[:1]
	normal.Source = "EXISTCSV(1)"
	if value, known := Verify(normal); !known || value != Constant(1) {
		t.Fatalf("normal EXISTCSV replay = %#v/%v", value, known)
	}
	zero := normal
	zero.Source = "1/(" + normal.Source + "-1)"
	zero.Nodes = append(zero.Nodes,
		ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		ExprNode{Kind: ExprBinary, Symbol: "-", Left: 3, Right: 4},
		ExprNode{Kind: ExprBinary, Symbol: "/", Left: 4, Right: 5},
	)
	zero.Root = 6
	if !HasZeroDivision(zero) {
		t.Fatal("authenticated normal EXISTCSV construction lost its zero proof")
	}
	if value, known := Verify(certificate); !known || value != Constant(1) {
		t.Fatalf("SP EXISTCSV replay = %#v/%v", value, known)
	}
	for _, test := range []struct {
		name  string
		facts FactReader
		args  []Value
	}{
		{name: "unknown sp", facts: riskExistCSVFacts{capability: capability, valid: true, values: map[string]Fact{"USER_SP": {Value: Interval(0, 1), Auth: "sp"}}}, args: []Value{Constant(1), Interval(0, 1)}},
		{name: "missing capability", facts: riskExistCSVFacts{}, args: []Value{Constant(1), Constant(1)}},
		{name: "wrong child provenance", facts: certificate.Facts, args: []Value{Constant(1), Constant(1)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := certificate
			candidate.Nodes = append([]ExprNode(nil), certificate.Nodes...)
			candidate.Facts = test.facts
			if test.name == "unknown sp" {
				candidate.Nodes[2] = ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_SP", Value: Interval(0, 1), Auth: "sp", Present: true}
				candidate.Source = "EXISTCSV(1,USER_SP)"
			}
			if test.name == "wrong child provenance" {
				candidate.Nodes[1].Provenance = MutableFactProvenance
			}
			if value, known := replayExistCSV(candidate, candidate.Nodes[candidate.Root], test.args); known || value.Tracked() {
				t.Fatalf("unsafe EXISTCSV replay = %#v/%v", value, known)
			}
			if value, ok := Verify(candidate); ok && value.Constant() {
				t.Fatalf("unsafe EXISTCSV certificate = %#v", value)
			}
		})
	}
}
