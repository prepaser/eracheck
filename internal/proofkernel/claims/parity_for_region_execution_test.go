package claims

import (
	"testing"

	proofloop "github.com/prepaser/eracheck/internal/proofkernel/loop"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func regionForFixture(body []string, last string) proofloop.ReturnRegionForWitness {
	texts := []string{"@MAIN", "FOR LOCAL,1,61"}
	texts = append(texts, body...)
	texts = append(texts, "NEXT", "@ITEM_LABEL(ARG)", "#FUNCTIONS", "SELECTCASE ARG", "CASE 1 TO "+last, `RETURNF "item"`, "CASEELSE", `RETURNF ""`, "ENDSELECT")
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Text: text, Active: true}
	}
	source := proofloop.CompileSource("MAIN.ERB", lines)
	scope, _ := source.Bind(source.Digest(), 2, 3)
	constant := func(n int) ExprCertificate {
		return ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprInteger, Value: Constant(n), Provenance: LiteralProvenance}}, Root: 1}
	}
	declaration := "#DIM SAVEDATA ITEM_VALUES,60"
	return proofloop.ReturnRegionForWitness{
		Scope: scope, Counter: "LOCAL", ArrayName: "ITEM_VALUES",
		Index: ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprFact, Symbol: "LOCAL", Value: Interval(1, 60), Provenance: MutableFactProvenance, Present: true, Auth: "for"}}, Root: 1, Facts: factMap{"LOCAL": {Value: Interval(1, 60), Auth: "for"}}},
		Range: proofloop.RangeWitness{IndexSource: "LOCAL", Counter: "LOCAL", Start: constant(1), End: constant(61), Step: constant(1), Array: proofsource.ArrayDeclarationWitness{Source: declaration, File: "ITEM.ERH", Line: 6, Name: "ITEM_VALUES", Size: 60, Dimension: 1, Digest: sourceDigest(declaration)}},
		Guard: proofloop.ReturnRegionsGuard{Source: `ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)`, Gate: proofloop.AuthenticateReturnRegionsFromSource(source, "ITEM_LABEL"),
			Callee: proofloop.ReturnRegionIdentity{File: "MAIN.ERB", Snapshot: source.Digest(), Name: "ITEM_LABEL", Statement: uint64(4 + len(body))}},
	}
}

func TestReturnRegionForCertifiesCompleteSafeLoop(t *testing.T) {
	w := regionForFixture([]string{`SIF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)`, "LOCAL:3++"}, "32")
	if !w.Guard.Gate.Valid() {
		t.Fatal("source gate invalid")
	}
	if ok, failure := proofloop.CertifiesReturnRegionFor(w); !ok {
		t.Fatalf("safe loop rejected: %+v", failure)
	}
	for _, mutation := range []func(*proofloop.ReturnRegionForWitness){
		func(w *proofloop.ReturnRegionForWitness) { w.Range.End = w.Range.Start },
		func(w *proofloop.ReturnRegionForWitness) { w.ArrayName = "OTHER" },
		func(w *proofloop.ReturnRegionForWitness) { w.Range.Array.Size = 100 },
		func(w *proofloop.ReturnRegionForWitness) { w.Scope = proofloop.Scope{} },
		func(w *proofloop.ReturnRegionForWitness) { w.Guard.Gate = proofloop.ReturnRegionsGate{} },
		func(w *proofloop.ReturnRegionForWitness) { w.Guard.Callee.File = "OTHER.ERB" },
		func(w *proofloop.ReturnRegionForWitness) { w.Guard.Callee.Snapshot = "stale" },
		func(w *proofloop.ReturnRegionForWitness) { w.Guard.Callee.Statement++ },
		func(w *proofloop.ReturnRegionForWitness) {
			w.Guard.Source = `ITEM_LABEL(LOCAL) == "" && ITEM_VALUES:(LOCAL)`
		},
	} {
		copy := w
		mutation(&copy)
		if ok, _ := proofloop.CertifiesReturnRegionFor(copy); ok {
			t.Fatal("mutated source proof accepted")
		}
	}
}

func TestReturnRegionForIfOffset(t *testing.T) {
	condition := `ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL + 1)`
	w := regionForFixture([]string{"IF " + condition, "LOCAL:3++", "ENDIF"}, "32")
	w.Guard.Source = condition
	w.Range.IndexSource = "LOCAL + 1"
	w.Index.Nodes = append(w.Index.Nodes,
		ExprNode{Kind: ExprInteger, Value: Constant(1), Provenance: LiteralProvenance},
		ExprNode{Kind: ExprBinary, Symbol: "+", Left: 1, Right: 2},
	)
	w.Index.Root = 3
	w.Index.Source = "LOCAL + 1"
	if ok, failure := proofloop.CertifiesReturnRegionFor(w); !ok {
		t.Fatalf("IF with offset rejected: %+v", failure)
	}
}

func TestReturnRegionForDistinguishesSafeRiskAndUnknown(t *testing.T) {
	for _, last := range []string{"32", "60"} {
		w := regionForFixture([]string{`SIF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)`, "LOCAL:3++"}, last)
		status, _ := proofloop.AssessReturnRegionFor(w)
		want := proofloop.RangeAccessSafe
		if last == "60" {
			want = proofloop.RangeAccessUnknown
		}
		if status != want {
			t.Fatalf("last %s: %v, want %v", last, status, want)
		}
	}
	condition := `ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL + 60)`
	w := regionForFixture([]string{"SIF " + condition, "LOCAL:3++"}, "32")
	w.Guard.Source = condition
	w.Range.IndexSource, w.Index.Source = "LOCAL + 60", "LOCAL + 60"
	w.Index.Nodes = append(w.Index.Nodes, ExprNode{Kind: ExprInteger, Value: Constant(60), Provenance: LiteralProvenance}, ExprNode{Kind: ExprBinary, Symbol: "+", Left: 1, Right: 2})
	w.Index.Root = 3
	if status, failure := proofloop.AssessReturnRegionFor(w); status != proofloop.RangeAccessRisk {
		t.Fatalf("first access failure not proved: %v %+v", status, failure)
	}
	w.Guard.Callee.Snapshot = "stale"
	if status, _ := proofloop.AssessReturnRegionFor(w); status != proofloop.RangeAccessUnknown {
		t.Fatal("stale callee certified a failure")
	}
	w.Guard.Callee.Snapshot = w.Guard.Gate.SnapshotDigest()
	w.Range.Array.Source = "#DIM CHARADATA ITEM_VALUES,60"
	w.Range.Array.Digest = sourceDigest(w.Range.Array.Source)
	if status, _ := proofloop.AssessReturnRegionFor(w); status != proofloop.RangeAccessUnknown {
		t.Fatal("unknown character selection certified an executed failure")
	}
}

func TestReturnRegionForRejectsUnprovenBodyAndUnsafeReads(t *testing.T) {
	for _, body := range [][]string{
		{`SIF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)`, "LOCAL:0++"},
		{`SIF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)`, "LOCAL:OTHER++"},
		{`SIF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)`, "LOCAL:3++", "BREAK"},
		{`SIF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)`, "LOCAL:3++", "$ENTRY"},
		{"LOCAL:3++", `SIF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)`},
		{`SIF ITEM_LABEL(LOCAL) != "" || ITEM_VALUES:(LOCAL)`, "LOCAL:3++"},
	} {
		w := regionForFixture(body, "32")
		if ok, _ := proofloop.CertifiesReturnRegionFor(w); ok {
			t.Fatalf("unsafe body accepted: %v", body)
		}
	}
	w := regionForFixture([]string{`SIF ITEM_LABEL(LOCAL) != "" && ITEM_VALUES:(LOCAL)`, "LOCAL:3++"}, "60")
	if ok, _ := proofloop.CertifiesReturnRegionFor(w); ok {
		t.Fatal("executed index60 accepted forsize60")
	}
}
