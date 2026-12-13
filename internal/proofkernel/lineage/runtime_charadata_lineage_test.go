package lineage

import (
	"crypto/sha256"
	"encoding/hex"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"testing"
)

func gameBaseDigest(source string) string {
	digest := sha256.Sum256([]byte(source))
	return hex.EncodeToString(digest[:])
}

func characterCatalogTestSource(identity, source string, conditional bool) CharacterCatalogSource {
	return CharacterCatalogSource{Identity: identity, Source: source, SHA256: sourceDigest(source), Conditional: conditional}
}

func TestRuntimeCharacterArrayElementLineage(t *testing.T) {
	witness := runtimeCharacterArrayElementFixture(t)
	if !VerifyRuntimeCharacterArrayElement(witness) {
		t.Fatal("source-bound CHARADATA element was not certified")
	}
	if !VerifyRuntimeFact(RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: witness.CFG.Nodes[witness.OriginNode].Source, Fact: witness.Fact, Target: "A:0:1", Value: witness.Value, CharacterDataElement: &witness}) {
		t.Fatal("specialized CHARADATA assignment dispatch rejected a valid witness")
	}
	mutations := []func(*RuntimeCharacterArrayElementWitness){
		func(w *RuntimeCharacterArrayElementWitness) { w.Fact = "$ARRAY:A:0:2" },
		func(w *RuntimeCharacterArrayElementWitness) { w.Value = Constant(8) },
		func(w *RuntimeCharacterArrayElementWitness) { w.CharacterCountAtUse.Value = Constant(3) },
		func(w *RuntimeCharacterArrayElementWitness) { w.CFG.Nodes[w.OriginNode].Source = "A:0:1 = 8" },
		func(w *RuntimeCharacterArrayElementWitness) {
			w.CFG.Nodes[w.UseNode].Source = "OUT = SUMCARRAY(A:99:1, 0, 0)"
		},
	}
	for index, mutate := range mutations {
		invalid := runtimeCharacterArrayElementFixture(t)
		mutate(&invalid)
		if VerifyRuntimeCharacterArrayElement(invalid) {
			t.Fatalf("mutated witness %d was accepted", index)
		}
	}
}

func TestRuntimeCharacterArrayLineageBindsOuterNodeAndCFG(t *testing.T) {
	base := runtimeCharacterArrayElementFixture(t)
	outer := RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: base.CFG.Nodes[base.OriginNode].Source, Fact: base.Fact, Target: "A:0:1", Value: base.Value, CharacterDataElement: &base}
	verify := func(node int, nodes []Node, witness RuntimeFactWitness) bool {
		verifier := runtimeFactLineageVerifier{nodes: nodes}
		ok, _ := verifier.outputWitness(node, witness.Value, witness)
		return ok
	}
	if !verify(base.OriginNode, base.CFG.Nodes, outer) {
		t.Fatal("valid outer lineage binding was rejected")
	}
	wrongOrigin := base
	wrongOrigin.CFG.Nodes[3].Source = wrongOrigin.CFG.Nodes[2].Source
	wrongOrigin.OriginNode = 3
	wrongOrigin.CharacterCountAtOrigin = wrongOrigin.CharacterCountAtUse
	wrongOrigin.CharacterCountAtOrigin.CFG = wrongOrigin.CFG
	wrongOrigin.CharacterCountAtOrigin.Node = 3
	wrongOrigin.CharacterCountAtUse.CFG = wrongOrigin.CFG
	for index := range wrongOrigin.CharacterCountAtUse.Transitions {
		transition := &wrongOrigin.CharacterCountAtUse.Transitions[index]
		if transition.CharacterDataPreservation != nil {
			transition.CharacterDataPreservation.CFG = wrongOrigin.CFG
			transition.CharacterDataPreservation.Source = wrongOrigin.CFG.Nodes[transition.Node].Source
		}
	}
	outer.CharacterDataElement = &wrongOrigin
	if !VerifyRuntimeCharacterArrayElement(wrongOrigin) || verify(base.OriginNode, base.CFG.Nodes, outer) {
		t.Fatal("specialized origin was not bound to the outer transition node")
	}
	base = runtimeCharacterArrayElementFixture(t)
	outer.CharacterDataElement = &base
	if !verify(base.OriginNode, base.CFG.Nodes, outer) {
		t.Fatal("fresh outer lineage binding was rejected")
	}
	changedCFG := append([]Node(nil), base.CFG.Nodes...)
	changedCFG[0].Source = "; different source identity"
	if verify(base.OriginNode, changedCFG, outer) {
		t.Fatal("specialized certificate was not bound to the outer CFG source")
	}
}

func TestRuntimeCharacterDataDeclarationAcceptsSaveModifierOrders(t *testing.T) {
	for _, source := range []string{"#DIM CHARADATA A,2"} {
		declaration := runtimeCharacterArrayDeclarationSource(source)
		if !runtimeCertifiesWritableCharacterDataDeclaration(declaration) {
			t.Errorf("valid declaration %q was rejected", source)
		}
		witness := runtimeCharacterArrayElementFixture(t)
		witness.Declaration = declaration
		if !VerifyRuntimeCharacterArrayElement(witness) {
			t.Errorf("lineage did not accept declaration %q", source)
		}
	}
	for _, source := range []string{"#DIM SAVEDATA CHARADATA A,2", "#DIM CHARADATA SAVEDATA A,2", "#DIM GLOBAL CHARADATA A,2", "#DIM CHARADATA GLOBAL A,2", "#DIM DYNAMIC CHARADATA A,2", "#DIM STATIC CHARADATA A,2", "#DIM CHARADATA SAVEDATA SAVEDATA A,2", "#DIM SAVEDATA CHARADATA CHARADATA A,2", "#DIM CHARADATA A,2 = 0", "#DIMS SAVEDATA CHARADATA A,2"} {
		if runtimeCertifiesWritableCharacterDataDeclaration(runtimeCharacterArrayDeclarationSource(source)) {
			t.Errorf("invalid declaration %q was accepted", source)
		}
	}
}

func TestRuntimeCharacterArrayWritePreservationIsNarrow(t *testing.T) {
	base := runtimeCharacterArrayElementFixture(t)
	declaration := base.Declaration
	count := base.CharacterCountAtOrigin
	count.CFG, count.Node = base.CFG, 3
	count.Transitions = append(append([]RuntimeFactTransition(nil), count.Transitions...), RuntimeFactTransition{Node: 2, CharacterDataPreservation: &RuntimeCharacterArrayWritePreservationWitness{CFG: base.CFG, Node: 2, Source: base.CFG.Nodes[2].Source, Declaration: declaration}})
	witness := RuntimeCharacterArrayWritePreservationWitness{CFG: base.CFG, Node: 3, Source: base.CFG.Nodes[3].Source, Declaration: declaration, CharacterCount: &count}
	for _, test := range []struct {
		fact  string
		value Value
		want  bool
	}{
		{"CHARANUM", Constant(2), true}, {"$ARRAY:A:0:1", Constant(7), true}, {"$ARRAY:A:0:1", Constant(-3), true},
	} {
		if got := VerifyRuntimeCharacterArrayWritePreservation(witness, test.fact, test.value); got != test.want {
			t.Fatalf("write preservation %s/%v = %v, want %v", test.fact, test.value, got, test.want)
		}
	}
	ordinary := runtimeOrdinaryArrayDeclaration()
	witness.FactDeclaration = &ordinary
	if !VerifyRuntimeCharacterArrayWritePreservation(witness, "$ARRAY:PLAIN:0", Constant(7)) {
		t.Fatal("bound ordinary array did not survive a distinct CHARADATA write")
	}
	other := runtimeCharacterArrayDeclarationSource("#DIM CHARADATA B,2")
	other.Name = "B"
	witness.FactDeclaration = &other
	if !VerifyRuntimeCharacterArrayWritePreservation(witness, "$ARRAY:B:0:1", Constant(7)) {
		t.Fatal("independently declared character array was not preserved")
	}
	other.Source = "#DIM REF CHARADATA B,2"
	other.Digest = sourceDigest(other.Source)
	if VerifyRuntimeCharacterArrayWritePreservation(witness, "$ARRAY:B:0:1", Constant(7)) {
		t.Fatal("unbound character REF alias was preserved")
	}
	witness.FactDeclaration = nil
	for _, test := range []struct{ name, source, fact string }{
		{"same element", "A:0:1 = 7", "$ARRAY:A:0:1"}, {"out-of-range fact", "A:0:1 = 7", "$ARRAY:A:1:2"}, {"dynamic selector", "A:INDEX:1 = 7", "CHARANUM"}, {"dynamic value", "A:0:1 = VALUE", "CHARANUM"}, {"expression call", "A:0:1 = F()", "CHARANUM"},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := witness
			invalid.Source, invalid.CFG.Nodes[3].Source = test.source, test.source
			invalid.CharacterCount.CFG = invalid.CFG
			if VerifyRuntimeCharacterArrayWritePreservation(invalid, test.fact, Constant(2)) {
				t.Fatalf("unsafe write %q preserved %s", test.source, test.fact)
			}
		})
	}
}

func TestRuntimeCharacterArrayElementRejectsMutationAndCallsBetweenWriteAndUse(t *testing.T) {
	for _, mutation := range []string{"DELCHARA 0", "CALL MUTATE"} {
		witness := runtimeCharacterArrayElementFixture(t)
		witness.CFG.Nodes[3].Source = mutation
		witness.CharacterCountAtOrigin.CFG = witness.CFG
		witness.CharacterCountAtUse.CFG = witness.CFG
		for index := range witness.CharacterCountAtUse.Transitions {
			transition := &witness.CharacterCountAtUse.Transitions[index]
			if transition.Node == 3 && transition.CharacterDataPreservation != nil {
				transition.CharacterDataPreservation.CFG = witness.CFG
				transition.CharacterDataPreservation.Source = mutation
			}
		}
		if VerifyRuntimeCharacterArrayElement(witness) {
			t.Fatalf("lineage crossed %q", mutation)
		}
	}
}

func runtimeCharacterArrayElementFixture(t *testing.T) RuntimeCharacterArrayElementWitness {
	t.Helper()
	const reset, add, write, other, use = "DELALLCHARA", "ADDCHARA 1,2", "A:0:1 = 7", "A:1:1 = 2", "OUT = SUMCARRAY(A:99:1, 0, 2)"
	cfg := CFGCertificate{Nodes: []Node{{Source: reset}, {Source: add}, {Source: write}, {Source: other}, {Source: use}}}
	declaration := runtimeCharacterArrayDeclaration()
	catalog := CharacterCatalog{Sources: []CharacterCatalogSource{characterCatalogTestSource("normal-1.csv", "NO,1\nCFLAG,0,0\n", false), characterCatalogTestSource("normal-2.csv", "NO,2\nCFLAG,0,0\n", false)}, Complete: true, SPCharacters: CharacterSPEnabled}
	resetTransition := RuntimeFactTransition{Node: 0, Witness: RuntimeFactWitness{Kind: RuntimeFactCharacterReset, Source: reset, Fact: "CHARANUM", Value: Constant(0)}}
	addTransition := RuntimeFactTransition{Node: 1, Witness: RuntimeFactWitness{Kind: RuntimeFactCharacterAdd, Source: add, Command: "ADDCHARA", IDs: []int64{1, 2}, Fact: "CHARANUM", Value: Constant(2), Previous: Constant(0), Catalog: catalog}}
	originCount := RuntimeFactLineageWitness{CFG: cfg, Node: 2, Fact: "CHARANUM", Value: Constant(2), Transitions: []RuntimeFactTransition{resetTransition, addTransition}}
	useCount := originCount
	useCount.Node = 4
	useCount.Transitions = append(append([]RuntimeFactTransition(nil), originCount.Transitions...), RuntimeFactTransition{Node: 2, CharacterDataPreservation: &RuntimeCharacterArrayWritePreservationWitness{CFG: cfg, Node: 2, Source: write, Declaration: declaration}}, RuntimeFactTransition{Node: 3, CharacterDataPreservation: &RuntimeCharacterArrayWritePreservationWitness{CFG: cfg, Node: 3, Source: other, Declaration: declaration}})
	return RuntimeCharacterArrayElementWitness{CFG: cfg, OriginNode: 2, UseNode: 4, Fact: "$ARRAY:A:0:1", Value: Constant(7), Declaration: declaration, CharacterCountAtOrigin: originCount, CharacterCountAtUse: useCount}
}

func runtimeCharacterArrayDeclaration() proofsource.ArrayDeclarationWitness {
	return runtimeCharacterArrayDeclarationSource("#DIM CHARADATA A,2")
}

func runtimeCharacterArrayDeclarationSource(source string) proofsource.ArrayDeclarationWitness {
	return proofsource.ArrayDeclarationWitness{Source: source, File: "MAIN.ERB", Line: 1, Name: "A", Dimension: 1, Size: 2, Dimensions: []int{2}, Digest: sourceDigest(source), CharacterData: true}
}

func runtimeOrdinaryArrayDeclaration() proofsource.ArrayDeclarationWitness {
	const source = "#DIM PLAIN,2"
	return proofsource.ArrayDeclarationWitness{Source: source, File: "MAIN.ERB", Line: 1, Name: "PLAIN", Dimension: 1, Size: 2, Dimensions: []int{2}, Digest: sourceDigest(source)}
}
