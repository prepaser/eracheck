package lineage

import "testing"

func TestForRangeSourceBindingBodyInterval(t *testing.T) {
	w := ForRangeLineageWitness{
		Header: "FOR I, 0, 2", Next: "NEXT", HeaderNode: 1, NextNode: 4, UseNode: 2,
		Body: []ForRangeLineageStatement{{Source: "PRINTL first"}, {Source: "PRINTL last"}},
		CFG:  CFGCertificate{Nodes: []Node{{Source: "PRINTL before"}, {Source: "FOR I, 0, 2"}, {Source: "PRINTL first"}, {Source: "PRINTL last"}, {Source: "NEXT"}, {Source: "PRINTL after"}}},
	}
	if !sourceBoundForRange(w) {
		t.Fatal("matching body rejected")
	}
	for _, i := range []int{2, 3} {
		changed := w
		changed.CFG.Nodes = append([]Node(nil), w.CFG.Nodes...)
		changed.CFG.Nodes[i].Source = "PRINTL changed"
		if sourceBoundForRange(changed) {
			t.Fatalf("body mismatch at %d accepted", i)
		}
	}
	w.CFG.Nodes[0].Source, w.CFG.Nodes[5].Source = "PRINTL different before", "PRINTL different after"
	if !sourceBoundForRange(w) {
		t.Fatal("statements outside the loop were compared to the body")
	}
}

func TestForRangeBodyChecksEachShadowAuthority(t *testing.T) {
	lines := referenceBindingLines("@MAIN", "RETURN")
	authority, names, syntax := referenceBindingAuthority(t, lines, false, true)
	shadow, ok := authority.Catalog().IssueFunctionShadowAuthority()
	if !ok {
		t.Fatal("missing function shadow authority")
	}
	context := CFGCertificate{Authority: authority, NamePolicy: names, SyntaxPolicy: syntax, Profile: EngineEmueraEM}
	body := []ForRangeLineageStatement{{FunctionShadowAuthority: &shadow}, {FunctionShadowAuthority: &shadow}}
	verify := func() bool {
		return sourceForRangeBodyWithProtected(context, body, "USER_I", "USER_I", nil, make(map[*ForRangeLineageWitness]bool), 0, false, names)
	}
	if !verify() {
		t.Fatal("valid repeated authority was rejected")
	}
	body[1].FunctionShadowAuthority = nil
	if verify() {
		t.Fatal("different missing authority was accepted")
	}
	body[1].FunctionShadowAuthority = &shadow
	authority.Context().Release()
	if verify() {
		t.Fatal("released source authority was accepted")
	}
}
