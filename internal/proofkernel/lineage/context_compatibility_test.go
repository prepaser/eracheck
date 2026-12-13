package lineage

import "testing"

func TestNestedForLineageRejectsForeignContext(t *testing.T) {
	inner := &ForRangeLineageWitness{Header: "FOR J, 0, 1", Next: "NEXT", Counter: "J", HeaderNode: 0, NextNode: 2, UseNode: 1,
		CFG:   CFGCertificate{NamePolicy: NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}, Nodes: []Node{{Source: "FOR J, 0, 1"}, {Source: "PRINTL live"}, {Source: "NEXT"}}},
		Start: forLineageLiteral(0), End: forLineageLiteral(1), Step: forLineageLiteral(1), Value: Interval(0, 0), Body: []ForRangeLineageStatement{{Source: "PRINTL live"}}}
	outer := ForRangeLineageWitness{Header: "FOR I, 0, 3", Next: "NEXT", Counter: "I", HeaderNode: 0, NextNode: 4, UseNode: 1,
		CFG:   CFGCertificate{Nodes: []Node{{Source: "FOR I, 0, 3"}, {Source: "FOR J, 0, 1"}, {Source: "PRINTL live"}, {Source: "NEXT"}, {Source: "NEXT"}}},
		Start: forLineageLiteral(0), End: forLineageLiteral(3), Step: forLineageLiteral(1), Value: Interval(0, 2), Body: []ForRangeLineageStatement{{Source: "FOR J, 0, 1", Nested: inner}, {Source: "PRINTL live"}, {Source: "NEXT"}}}
	outer.CFG.NamePolicy = inner.CFG.NamePolicy
	if !CertifiesForRangeLineage(outer) {
		t.Fatal("matching nested FOR context was rejected")
	}
	outer.CFG.NamePolicy = NamePolicy{}
	if CertifiesForRangeLineage(outer) {
		t.Fatal("foreign nested FOR context was accepted")
	}
}

func TestResourceFactLineageRejectsForeignContext(t *testing.T) {
	for name, mutate := range map[string]func(*ResourceFactLineageWitness){
		"profile": func(w *ResourceFactLineageWitness) { w.Transitions[0].Witness.Engine = EngineEmuera1824 },
		"policy": func(w *ResourceFactLineageWitness) {
			w.Transitions[0].Witness.NamePolicy = NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
		},
	} {
		t.Run(name, func(t *testing.T) {
			witness := ResourceFactLineageWitness{CFG: CFGCertificate{Profile: EngineEmueraEM, Nodes: []Node{{Source: `MAP_CREATE("items")`}, {Source: `IF MAP_EXIST("items")`}}}, Node: 1, Fact: "$STATE:MAP:items", Value: Constant(1), Transitions: []ResourceFactTransition{{Node: 0, Witness: ResourceStateWitness{Source: `MAP_CREATE("items")`, Engine: EngineEmueraEM, Family: "map", Key: "items", Previous: Constant(0), Value: Constant(1)}}}}
			if !VerifyResourceFactLineage(witness) {
				t.Fatal("matching resource context was rejected")
			}
			mutate(&witness)
			if VerifyResourceFactLineage(witness) {
				t.Fatal("foreign resource context was accepted")
			}
		})
	}
}

func TestResourceLineageTreatsGraphicsLifecycleAsSpriteDependency(t *testing.T) {
	for _, source := range []string{`GCREATE(0, 1, 1)`, `GDISPOSE(0)`} {
		if ResourceSourcePreservesFamily(source, "sprite", NamePolicy{}, SyntaxPolicy{}, nil, EngineEmueraEM) {
			t.Fatalf("graphics lifecycle was certified as sprite-preserving: %s", source)
		}
	}
	witness := ResourceFactLineageWitness{CFG: CFGCertificate{Profile: EngineEmueraEM, Nodes: []Node{{Source: `GDISPOSE(0)`}, {Source: `IF SPRITECREATED("icon")`}}}, Node: 1, Fact: "$STATE:SPRITE:ICON", Value: Constant(1), Transitions: []ResourceFactTransition{{Node: 0, PreserveResource: &ResourceStateWitness{Source: `GDISPOSE(0)`, Engine: EngineEmueraEM, Family: "graphics", Key: "0", Value: Constant(0)}}}}
	if VerifyResourceFactLineage(witness) {
		t.Fatal("graphics lifecycle transition preserved sprite state")
	}
}
