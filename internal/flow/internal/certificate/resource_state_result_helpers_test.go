package certificate

import (
	"testing"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	proofcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestProofResourceStateResultFactKeys(t *testing.T) {
	stringCertificate := Certificate{Nodes: []ProofCertificateNode{{}, {Kind: proofCertificateString, Provenance: proofProvenanceLiteral, Symbol: "item"}}, Args: []uint32{1}}
	integerCertificate := Certificate{Nodes: []ProofCertificateNode{{}, {Kind: proofCertificateInteger, Provenance: proofProvenanceLiteral, Value: flowvalue.Constant(2)}}, Args: []uint32{1}}
	assetCertificate := Certificate{Nodes: []ProofCertificateNode{{}, {Kind: proofCertificateString, Provenance: proofProvenanceLiteral, Symbol: "asset"}}, Args: []uint32{1}}
	node := ProofCertificateNode{Count: 1}
	for _, test := range []struct {
		name, family, want string
		certificate        Certificate
	}{
		{"map", "map", "$STATE:MAP:item", stringCertificate}, {"xml string", "xml", "$STATE:XML:item", stringCertificate},
		{"xml integer", "xml", "$STATE:XML:2", integerCertificate}, {"datatable", "datatable", "$STATE:DT:item", stringCertificate},
		{"graphics", "graphics", "$STATE:GRAPHICS:2", integerCertificate}, {"sprite", "sprite", "$STATE:SPRITE:ASSET", assetCertificate},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, ok := proofResourceStateResultFactKey(test.certificate, node, test.family)
			if !ok || got != test.want {
				t.Fatalf("fact key = %q, %v; want %q, true", got, ok, test.want)
			}
		})
	}
	for _, invalid := range []struct {
		certificate Certificate
		node        ProofCertificateNode
		family      string
	}{
		{stringCertificate, ProofCertificateNode{}, "sprite"}, {stringCertificate, ProofCertificateNode{First: 2, Count: 1}, "sprite"},
		{stringCertificate, node, "unknown"}, {integerCertificate, node, "sprite"},
	} {
		if _, ok := proofResourceStateResultFactKey(invalid.certificate, invalid.node, invalid.family); ok {
			t.Fatalf("invalid fact key accepted: %+v", invalid)
		}
	}
}

func TestProofStateResultProfilesAndValues(t *testing.T) {
	both := proofcontracts.StateResultProfiles{EmueraEM: true, Emuera1824: true}
	if !proofStateResultProfileSupported(both, pkvalue.EngineCommon) || !proofStateResultProfileSupported(both, pkvalue.EngineEmueraEM) || !proofStateResultProfileSupported(both, pkvalue.EngineEmuera1824) || proofStateResultProfileSupported(both, pkvalue.EngineProfile(255)) {
		t.Fatal("state result profile selection failed")
	}
	for _, test := range []struct {
		result proofcontracts.StateResult
		want   flowvalue.Value
		ok     bool
	}{
		{proofcontracts.StateResult{Kind: proofcontracts.StateResultInteger, Integer: 3}, flowvalue.Constant(3), true},
		{proofcontracts.StateResult{Kind: proofcontracts.StateResultString, String: "x"}, flowvalue.StringConstant("x"), true},
		{proofcontracts.StateResult{}, flowvalue.Unknown(), false},
	} {
		got, ok := replayProofStateResult(test.result)
		if ok != test.ok || test.ok && !flowvalue.SameProofValue(got, test.want) {
			t.Fatalf("state result = %#v, %v; want %#v, %v", got, ok, test.want, test.ok)
		}
	}
}
