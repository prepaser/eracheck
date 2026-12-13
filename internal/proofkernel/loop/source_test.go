package loop

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func sourceFixture() []pksource.Line {
	return []pksource.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "FOR I, 0, 2", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "SIF I >= 0", Active: true},
		{ID: 4, Line: 4, EndLine: 4, Text: "PRINTV I", Active: true},
		{ID: 5, Line: 5, EndLine: 5, Text: "NEXT", Active: true},
	}
}

func TestSourceBindsCompleteLoopAndPhysicalSuccessor(t *testing.T) {
	lines := sourceFixture()
	compiled := CompileSource("MAIN.ERB", lines)
	if compiled == nil {
		t.Fatal("source failed to compile")
	}
	scope, ok := compiled.Bind(compiled.Digest(), 2, 3)
	if !ok || !scope.HasConditionalControl() || !scope.HasValidSIFSuccessor() {
		t.Fatal("complete source and adjacent SIF successor did not bind")
	}
	lines[3].Line = 8
	if !scope.HasValidSIFSuccessor() {
		t.Fatal("caller changed the compiled snapshot")
	}
	changed := CompileSource("MAIN.ERB", lines)
	if _, ok := changed.Bind(compiled.Digest(), 2, 3); ok {
		t.Fatal("changed file accepted the old digest")
	}
	changedScope, ok := changed.Bind(changed.Digest(), 2, 3)
	if !ok || changedScope.HasValidSIFSuccessor() {
		t.Fatal("nonadjacent successor accepted")
	}
}

func TestSourceRejectsIncompleteNestedAndForeignScopes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func([]pksource.Line) []pksource.Line
		header uint64
		access uint64
	}{
		{"duplicate id", func(lines []pksource.Line) []pksource.Line { lines[3].ID = 2; return lines }, 2, 3},
		{"foreign access", func(lines []pksource.Line) []pksource.Line { return lines }, 2, 19},
		{"missing next", func(lines []pksource.Line) []pksource.Line { return lines[:4] }, 2, 3},
		{"ambiguous body", func(lines []pksource.Line) []pksource.Line { lines[3].Ambiguous = true; return lines }, 2, 3},
		{"conditional loop", func(lines []pksource.Line) []pksource.Line {
			return append([]pksource.Line{{ID: 9, Text: "@MAIN", Active: true}, {ID: 10, Text: "IF 1", Active: true}}, append(lines[1:], pksource.Line{ID: 11, Text: "ENDIF", Active: true})...)
		}, 2, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			compiled := CompileSource("MAIN.ERB", tc.change(sourceFixture()))
			if compiled != nil {
				if _, ok := compiled.Bind(compiled.Digest(), tc.header, tc.access); ok {
					t.Fatal("invalid source scope accepted")
				}
			}
		})
	}
	unknown := policy.NamePolicy{Configured: true}
	compiled := CompileSource("MAIN.ERB", sourceFixture(), unknown)
	if _, ok := compiled.Bind(compiled.Digest(), 2, 3); ok {
		t.Fatal("unknown name policy accepted")
	}
}

func TestSourceCatalogAttachmentAndRelease(t *testing.T) {
	lines := gateSourceReader(sourceFixture())
	live := pksource.CompileDeclarations(lines, policy.DefaultNamePolicy())
	changed := append(gateSourceReader(nil), lines...)
	changed[3].Text = "PRINTV I + 1"
	src := CompileSource("test.erb", changed)
	ctx := NewContext(live)
	if !src.AttachContext(ctx) {
		t.Fatal("live catalog should accept matching headers")
	}
	if _, ok := src.ProjectReturnRegionGate("MAIN"); ok {
		t.Fatal("different file body accepted for project gate")
	}
	private := pksource.CompileDeclarationSnapshot(lines, policy.DefaultNamePolicy())
	if CompileSource("test.erb", changed).AttachContext(NewContext(private)) {
		t.Fatal("private snapshot accepted different file body")
	}
	ctx.Release()
	scope, ok := src.Bind(src.Digest(), 2, 3)
	if !ok || scope.authenticatesArray(pksource.ArrayDeclarationWitness{}) {
		t.Fatal("released context accepted array authority")
	}
	if arrays := sourceForExecutionArrays(src); len(arrays) != 0 {
		t.Fatal("released context returned array evidence")
	}
}

type sourceFactMap map[string]expr.Fact

func (m sourceFactMap) Lookup(name string) (expr.Fact, bool) { f, ok := m[name]; return f, ok }

func forSourceFixture(body ...string) *Source {
	lines := []pksource.Line{{ID: 1, Text: "@MAIN", Active: true}, {ID: 2, Text: "FOR I, 0, 3", Active: true}}
	for i, text := range body {
		lines = append(lines, pksource.Line{ID: uint64(i + 3), Text: text, Active: true})
	}
	lines = append(lines, pksource.Line{ID: uint64(len(lines) + 1), Text: "NEXT", Active: true}, pksource.Line{ID: 99, Text: "@OTHER", Active: true}, pksource.Line{ID: 100, Text: "RETURN", Active: true})
	return CompileSource("MAIN.ERB", lines)
}

func TestForSourceDerivesCompleteBody(t *testing.T) {
	for _, barrier := range []string{"$LABEL", "BREAK", "I += 1", "RETURN", "CALL CHANGE"} {
		source := forSourceFixture("VALUES:(I+1) = 0", barrier)
		scope, ok := source.Bind(source.Digest(), 2, 3)
		if !ok {
			t.Fatal("valid interval missing")
		}
		claim, ok := scope.rangeWitness(RangeWitness{Header: "FOR I,0,1", Next: "RETURN", Body: []string{"VALUES:(I+1) = 0"}})
		if !ok || claim.Header != "FOR I, 0, 3" || claim.Next != "NEXT" || len(claim.Body) != 2 || claim.Body[1] != barrier {
			t.Fatalf("source instruction omitted: %+v", claim)
		}
		if sourceStraightForBody(claim.Body, "I", "VALUES") {
			t.Fatalf("unsafe complete body accepted: %s", barrier)
		}
		if _, ok := source.Bind("forged", 2, 3); ok {
			t.Fatal("digest mismatch accepted")
		}
		if _, ok := source.Bind(source.Digest(), 2, 100); ok {
			t.Fatal("cross-function access accepted")
		}
	}
}

func TestForSourceRejectsMalformedAndChangedSnapshots(t *testing.T) {
	for _, text := range []string{"@OTHER", "NEXT BROKEN"} {
		source := CompileSource("MAIN", []pksource.Line{{ID: 1, Text: "@MAIN", Active: true}, {ID: 2, Text: "FOR I,0,3", Active: true}, {ID: 3, Text: "PRINTS VALUES:I", Active: true}, {ID: 4, Text: text, Active: true}})
		if _, ok := source.Bind(source.Digest(), 2, 3); ok {
			t.Fatalf("malformed function closed loop: %s", text)
		}
	}
	lines := []pksource.Line{{ID: 1, Text: "@MAIN", Active: true}, {ID: 2, Text: "FOR I,0,3", Active: true}, {ID: 3, Text: "BREAK", Active: true}, {ID: 4, Text: "NEXT", Active: true}}
	original := CompileSource("MAIN", lines)
	lines[2].Text = "PRINTS VALUES:I"
	changed := CompileSource("MAIN", lines)
	if _, ok := changed.Bind(original.Digest(), 2, 3); ok {
		t.Fatal("different source accepted old identity")
	}
	scope, _ := original.Bind(original.Digest(), 2, 3)
	w, _ := scope.rangeWitness(RangeWitness{})
	if w.Body[0] != "BREAK" {
		t.Fatal("caller changed frozen source")
	}
	lines[2].ID = 2
	if CompileSource("MAIN", lines) != nil {
		t.Fatal("duplicate source identity accepted")
	}
}

func FuzzForSourceDoesNotAcceptForeignAccess(f *testing.F) {
	f.Add("BREAK", uint64(100))
	f.Fuzz(func(t *testing.T, text string, id uint64) {
		source := forSourceFixture(text)
		scope, ok := source.Bind(source.Digest(), 2, id)
		if ok && (id != 3 || scope.source != source) {
			t.Fatal("access escaped source loop")
		}
	})
}

func TestForScopeAuthenticatesScalarDestination(t *testing.T) {
	for _, test := range []struct {
		declaration string
		accepted    bool
	}{
		{"#DIM VALUE", true}, {"#DIM DYNAMIC VALUE", true}, {"#DIM STATIC VALUE", true},
		{"#DIM VALUE,2", false}, {"#DIM REF VALUE", false}, {"#DIM CONST VALUE=0", false},
		{"#DIMS VALUE", false}, {"#DIM GLOBAL VALUE", false}, {"", false},
	} {
		lines := []pksource.Line{{ID: 1, Text: "@MAIN", Active: true}, {ID: 2, Text: test.declaration, Active: true}, {ID: 3, Text: "FOR I,0,4", Active: true}, {ID: 4, Text: "VALUE=VALUES:I", Active: true}, {ID: 5, Text: "NEXT", Active: true}}
		source := CompileSource("MAIN", lines)
		scope, ok := source.Bind(source.Digest(), 3, 4)
		if !ok || scope.localScalars()["VALUE"] != test.accepted {
			t.Fatalf("declaration %q: %v", test.declaration, scope.localScalars())
		}
		lines = append(lines, pksource.Line{ID: 6, Text: "#DIM VALUE", Active: true})
		source = CompileSource("MAIN", lines)
		scope, _ = source.Bind(source.Digest(), 3, 4)
		if scope.localScalars()["VALUE"] {
			t.Fatalf("duplicate or late declaration accepted: %q", test.declaration)
		}
	}
}

func TestForScopeBindsUnconditionalAccessIndex(t *testing.T) {
	constant := func(n int) expr.ExprCertificate {
		return expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprInteger, Value: value.Constant(n), Provenance: expr.LiteralProvenance}}, Root: 1}
	}
	index := expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprFact, Symbol: "I", Value: value.Interval(0, 2), Provenance: expr.MutableFactProvenance, Present: true, Auth: "for"}}, Root: 1, Facts: sourceFactMap{"I": {Value: value.Interval(0, 2), Auth: "for"}}}
	decl := "#DIM VALUES,2"
	w := RangeWitness{IndexSource: "I", Counter: "I", Start: constant(0), End: constant(3), Step: constant(1), Array: pksource.ArrayDeclarationWitness{Source: decl, File: "MAIN.ERB", Line: 2, Name: "VALUES", Size: 2, Dimension: 1, Digest: sourceDigest(decl)}}
	for _, body := range []string{"VALUES:I=0", "VALUES:0=0", "PRINTL VALUES:I"} {
		source := forSourceFixture(body)
		scope, _ := source.Bind(source.Digest(), 2, 3)
		ok, _ := scope.CertifiesIndexOutOfBounds(index, w)
		if ok != (body == "VALUES:I=0") {
			t.Fatalf("source index binding failed for %q: %v", body, ok)
		}
	}
}
