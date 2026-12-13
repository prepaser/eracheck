package lineage

import (
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"testing"
)

func strictTestSyntax() SyntaxPolicy {
	return SyntaxPolicy{AllowFullWidthSpace: false, CommandCaseSensitive: true, Configured: true}
}

func TestRuntimeFactPreserveBindsSyntaxPolicy(t *testing.T) {
	syntax := strictTestSyntax()
	makeWitness := func(command string) RuntimeFactLineageWitness {
		return RuntimeFactLineageWitness{
			CFG: CFGCertificate{SyntaxPolicy: syntax, Nodes: []Node{
				{Source: "VALUE = 0"}, {Source: command}, {Source: "PRINTL after"},
			}},
			Node: 2, Fact: "VALUE", Value: Constant(0),
			Transitions: []RuntimeFactTransition{
				{Node: 0, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "VALUE = 0", Fact: "VALUE", Target: "VALUE", Value: Constant(0), Declarations: []MutationDeclaration{{Name: "VALUE", Source: "#DIM VALUE"}}}},
				{Node: 1, Preserve: true}, {Node: 2, Preserve: true},
			},
		}
	}
	if !VerifyRuntimeFactLineage(makeWitness("IF VALUE >= 1")) {
		t.Fatal("valid exact-policy Preserve baseline was rejected")
	}
	if VerifyRuntimeFactLineage(makeWitness("if VALUE >= 1")) {
		t.Fatal("Preserve accepted a command rejected by the authenticated syntax policy")
	}
	if VerifyRuntimeFactLineage(makeWitness("IF\u3000VALUE >= 1")) {
		t.Fatal("Preserve accepted full-width syntax rejected by the authenticated policy")
	}
}

func TestCharacterIdentityBindsSyntaxPolicy(t *testing.T) {
	makeWitness := func(origin string) CharacterIdentityWitness {
		return CharacterIdentityWitness{CFG: CFGCertificate{SyntaxPolicy: strictTestSyntax(), Nodes: []Node{{Source: origin}, {Source: "IF CFLAG:0 != 2"}}}, OriginNode: 0, UseNode: 1, Fact: "$ARRAY:CFLAG:0"}
	}
	if !VerifyCharacterIdentity(makeWitness("CFLAG:0 = 2")) {
		t.Fatal("valid exact-policy character identity baseline was rejected")
	}
	if VerifyCharacterIdentity(makeWitness("CFLAG:0\u3000=\u30002")) {
		t.Fatal("character identity accepted a full-width assignment rejected by the CFG syntax policy")
	}
}

func TestCharacterElementBindsSyntaxPolicy(t *testing.T) {
	syntax := strictTestSyntax()
	declarationSource := "#DIM CHARADATA A,2"
	declaration := proofsource.ArrayDeclarationWitness{Source: declarationSource, File: "MAIN.ERB", Line: 1, Name: "A", Dimension: 1, Size: 2, Dimensions: []int{2}, Digest: sourceDigest(declarationSource), CharacterData: true}
	makeWitness := func(write string) RuntimeCharacterArrayElementWitness {
		cfg := CFGCertificate{SyntaxPolicy: syntax, Nodes: []Node{{Source: "DELALLCHARA"}, {Source: "ADDVOIDCHARA"}, {Source: "ADDVOIDCHARA"}, {Source: write}, {Source: "OUT = SUMCARRAY(A:99:1, 0, 2)"}}}
		reset := RuntimeFactTransition{Node: 0, Witness: RuntimeFactWitness{Kind: RuntimeFactCharacterReset, Source: "DELALLCHARA", Fact: "CHARANUM", Value: Constant(0)}}
		firstAdd := RuntimeFactTransition{Node: 1, Witness: RuntimeFactWitness{Kind: RuntimeFactCharacterAdd, Source: "ADDVOIDCHARA", Command: "ADDVOIDCHARA", Fact: "CHARANUM", Previous: Constant(0), Value: Constant(1)}}
		secondAdd := RuntimeFactTransition{Node: 2, Witness: RuntimeFactWitness{Kind: RuntimeFactCharacterAdd, Source: "ADDVOIDCHARA", Command: "ADDVOIDCHARA", Fact: "CHARANUM", Previous: Constant(1), Value: Constant(2)}}
		originCount := RuntimeFactLineageWitness{CFG: cfg, Node: 3, Fact: "CHARANUM", Value: Constant(2), Transitions: []RuntimeFactTransition{reset, firstAdd, secondAdd}}
		useCount := RuntimeFactLineageWitness{CFG: cfg, Node: 4, Fact: "CHARANUM", Value: Constant(2), Transitions: []RuntimeFactTransition{reset, firstAdd, secondAdd, {Node: 3, CharacterDataPreservation: &RuntimeCharacterArrayWritePreservationWitness{CFG: cfg, Node: 3, Source: write, Declaration: declaration}}}}
		return RuntimeCharacterArrayElementWitness{CFG: cfg, OriginNode: 3, UseNode: 4, Fact: "$ARRAY:A:0:1", Value: Constant(7), Declaration: declaration, CharacterCountAtOrigin: originCount, CharacterCountAtUse: useCount}
	}
	baseline := makeWitness("A:0:1 = 7")
	if !VerifyRuntimeCharacterArrayElement(baseline) {
		t.Fatal("valid exact-policy character element baseline was rejected")
	}
	if VerifyRuntimeCharacterArrayElement(makeWitness("A:0:1\u3000=\u30007")) {
		t.Fatal("character element accepted a full-width assignment rejected by the CFG syntax policy")
	}
}
