package expr

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

func paritySourceDigest(text string) string {
	digest := sha256.Sum256([]byte(text))
	return hex.EncodeToString(digest[:])
}

func parityERDCapability(t *testing.T) source.ERDNameCapability {
	t.Helper()
	table := "0,Zero\n1,One\n"
	capability, ok := source.IssueERDNameCapability(
		source.ERDTableWitness{
			Variable: "VALUES", Dimension: 1,
			Sources: []source.ERDSourceWitness{{Identity: "VALUES.ERD", Source: table, SHA256: paritySourceDigest(table)}},
		},
		source.ERDDeclarationWitness{
			Identity: "V.ERH:1", Source: "#DIM VALUES, 2\n", SHA256: paritySourceDigest("#DIM VALUES, 2\n"),
			Name: "VALUES", Dimensions: []int{2},
		},
		EngineEmueraEM, source.ERDNamePolicyFold,
	)
	if !ok {
		t.Fatal("ERD capability was not issued")
	}
	return capability
}

func parityERDCertificate(capability *source.ERDNameCapability, name string, first, second ExprNode, third *ExprNode) ExprCertificate {
	nodes := []ExprNode{{}, first, second}
	args := []uint32{1, 2}
	if third != nil {
		nodes = append(nodes, *third)
		args = append(args, 3)
	}
	nodes = append(nodes, ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: name, First: 0, Count: uint32(len(args)), ERDName: capability})
	return ExprCertificate{Nodes: nodes, Args: args, Root: uint32(len(nodes) - 1), Facts: factMap{}, Contracts: contracts.VerifierContracts, Profile: EngineEmueraEM}
}

func TestERDNameCapabilityUsesNativeExactKeywords(t *testing.T) {
	capability := parityERDCapability(t)
	for _, alias := range []string{"zero", " Zero ", "　Zero　"} {
		if index, ok := capability.QueryIndex("VALUES", alias, 1, false); !ok || index != -1 {
			t.Fatalf("keyword %q = %d/%v", alias, index, ok)
		}
	}
	for _, variable := range []string{" VALUES ", "　VALUES　"} {
		if _, ok := capability.QueryIndex(variable, "Zero", 1, false); ok {
			t.Fatalf("literal variable name %q was trimmed", variable)
		}
		certificate := parityERDCertificate(&capability, "GETNUMB",
			ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: variable},
			ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "Zero"}, nil)
		if _, ok := Verify(certificate); ok {
			t.Fatalf("padded GETNUMB variable %q was certified", variable)
		}
	}
}

func TestERDNameCapabilityAuthenticatesExpressionReplay(t *testing.T) {
	capability := parityERDCapability(t)
	certificate := parityERDCertificate(&capability, "ERDNAME",
		ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "VALUES", Value: Unknown()},
		ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}, nil)
	value, ok := Verify(certificate)
	if !ok || value != String("One") {
		t.Fatalf("ERD name replay = %#v, %v", value, ok)
	}
	certificate.Nodes[1].Symbol = "OTHER"
	if _, ok := Verify(certificate); ok {
		t.Fatal("mismatched ERD variable was accepted")
	}
}

func TestERDNameCapabilityAuthenticatesGETNUMAndGETNUMB(t *testing.T) {
	capability := parityERDCapability(t)
	for _, test := range []struct {
		name  string
		first ExprNode
		alias ExprNode
		want  Value
	}{
		{"GETNUM", ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "VALUES", Value: Unknown()}, ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "Zero"}, Constant(0)},
		{"GETNUMB", ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "VALUES"}, ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "One"}, Constant(1)},
		{"GETNUM missing", ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "VALUES", Value: Unknown()}, ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "missing"}, Constant(-1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			name := test.name
			if len(name) > 6 && name[:6] == "GETNUM" {
				name = name[:6]
			}
			certificate := parityERDCertificate(&capability, name, test.first, test.alias, nil)
			if test.name == "GETNUMB" {
				certificate.Nodes[certificate.Root].Symbol = "GETNUMB"
			}
			value, ok := Verify(certificate)
			if !ok || value != test.want {
				t.Fatalf("value = %#v, %v; want %#v, true", value, ok, test.want)
			}
			if test.name == "GETNUM" {
				certificate.Source = `GETNUM(VALUES, "One")`
				if _, ok := Verify(certificate); ok {
					t.Fatal("source-mismatched ERD certificate was accepted")
				}
			}
		})
	}
}

func TestERDNameCapabilityRejectsMutatedCertificates(t *testing.T) {
	capability := parityERDCapability(t)
	valid := parityERDCertificate(&capability, "GETNUM",
		ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "VALUES", Value: Unknown()},
		ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "Zero"}, nil)
	valid.Source = `GETNUM(VALUES, "Zero")`
	if value, ok := Verify(valid); !ok || value != Constant(0) {
		t.Fatalf("source-bound ERD certificate = %#v, %v", value, ok)
	}
	mutations := []struct {
		name string
		edit func(*ExprCertificate)
	}{
		{"wrong variable", func(certificate *ExprCertificate) { certificate.Nodes[1].Symbol = "OTHER" }},
		{"wrong variable kind", func(certificate *ExprCertificate) {
			certificate.Nodes[1].Kind = ExprString
			certificate.Nodes[1].Provenance = LiteralProvenance
		}},
		{"wrong alias kind", func(certificate *ExprCertificate) {
			certificate.Nodes[2].Kind = ExprInteger
			certificate.Nodes[2].Provenance = LiteralProvenance
			certificate.Nodes[2].Value = Constant(0)
		}},
		{"wrong dimension", func(certificate *ExprCertificate) {
			certificate.Nodes = append(certificate.Nodes, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(2)})
			certificate.Args = append(certificate.Args, uint32(len(certificate.Nodes)-1))
			certificate.Nodes[certificate.Root].Count = 3
		}},
		{"missing capability", func(certificate *ExprCertificate) {
			certificate.Nodes[certificate.Root].ERDName = &source.ERDNameCapability{}
		}},
		{"non ERD call", func(certificate *ExprCertificate) { certificate.Nodes[certificate.Root].Symbol = "OTHER" }},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			certificate := valid
			certificate.Nodes = append([]ExprNode(nil), valid.Nodes...)
			certificate.Args = append([]uint32(nil), valid.Args...)
			mutation.edit(&certificate)
			if _, ok := Verify(certificate); ok {
				t.Fatal("mutated ERD certificate was accepted")
			}
		})
	}
}

func TestERDNameCatalogCapabilityKeepsPolicyAndRankBoundaries(t *testing.T) {
	capability := parityERDCapability(t)
	catalog, ok := source.NewERDNameCatalog([]source.ERDNameCapability{capability})
	if !ok {
		t.Fatal("catalog was not created")
	}
	if _, ok := catalog.Capability("VALUES", 2, false); ok {
		t.Fatal("wrong rank capability was exposed")
	}
	if _, ok := catalog.Capability("values", 1, false); !ok {
		t.Fatal("folded variable capability was not exposed")
	}
	if _, ok := catalog.QueryName("VALUES", 2, 1, false); ok {
		t.Fatal("out-of-bound name query was accepted")
	}
}

func TestExistVarExpressionRequiresProfileLiteralAndCapability(t *testing.T) {
	declaration := "#DIM CONST VALUE = 1"
	catalog, ok := source.NewExistVarCatalog([]source.ExistVarDeclarationEvidence{{
		Identity: "globals.erh:1", Source: declaration, SHA256: paritySourceDigest(declaration), Name: "VALUE",
	}})
	if !ok {
		t.Fatal("valid catalog rejected")
	}
	capability, ok := catalog.Query("VALUE")
	if !ok {
		t.Fatal("missing VALUE capability")
	}
	facts := factMap{"$EXISTVAR:VALUE": {Value: Constant(5), Auth: "existvar"}}
	certificate := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "VALUE"},
			{Kind: ExprFact, Provenance: ImmutableFactProvenance, Symbol: "$EXISTVAR:VALUE", Value: Constant(5), Auth: "existvar", Present: true, ExistVar: &capability},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "EXISTVAR", Count: 1, Left: 2},
		},
		Args: []uint32{1}, Root: 3, Source: `EXISTVAR("VALUE")`, Facts: facts,
		Contracts: contracts.VerifierContracts, Profile: EngineEmueraEM,
	}
	if value, ok := Verify(certificate); !ok || value != Constant(5) {
		t.Fatalf("EXISTVAR certificate = %#v, %t", value, ok)
	}
	common := certificate
	common.Profile = EngineCommon
	if value, ok := Verify(common); !ok || value != Interval(0, 31) {
		t.Fatalf("common EXISTVAR = %#v, %t", value, ok)
	}
	exact := certificate
	exact.NamePolicy = NamePolicy{Configured: true, Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact}
	if value, ok := Verify(exact); !ok || value != Interval(0, 31) {
		t.Fatalf("uncertified exact-name EXISTVAR = %#v, %t", value, ok)
	}
	mutated := source.ExistVarCapability{}
	certificate.Nodes[2].ExistVar = &mutated
	if value, ok := Verify(certificate); !ok || value != Interval(0, 31) {
		t.Fatalf("mutated EXISTVAR capability = %#v, %t", value, ok)
	}
}

func TestGameBaseDefaultCharacterExpressionRequiresCapability(t *testing.T) {
	text := "最初からいるキャラ,2\n"
	witness := source.GameBaseDefaultCharacterWitness{Identity: "CSV/GameBase.csv", Source: text, SHA256: paritySourceDigest(text)}
	capability, ok := source.IssueGameBaseDefaultCharacterCapability(witness)
	if !ok {
		t.Fatal("valid capability was not issued")
	}
	facts := factMap{"GAMEBASE_DEFAULTCHARA": {Value: Constant(2), Auth: "gamebase"}}
	certificate := ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprFact, Provenance: ImmutableFactProvenance, Symbol: "GAMEBASE_DEFAULTCHARA", Value: Constant(2), Auth: "gamebase", Present: true, GameBase: &capability}},
		Root:  1, Facts: facts,
	}
	if value, ok := Verify(certificate); !ok || value != Constant(2) {
		t.Fatalf("GameBase certificate = %#v, %t", value, ok)
	}
	capability = source.GameBaseDefaultCharacterCapability{}
	certificate.Nodes[1].GameBase = &capability
	if _, ok := Verify(certificate); ok {
		t.Fatal("mutated GameBase capability was accepted")
	}
}
