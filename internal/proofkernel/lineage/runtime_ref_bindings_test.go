package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

type referenceBindingReader struct {
	declarationCatalogReader
	opaque bool
}

func (r referenceBindingReader) FunctionNamesOpaque() bool { return r.opaque }

func referenceBindingAuthority(t *testing.T, lines []source.Line, opaque, snapshot bool) (*CFGAuthority, NamePolicy, SyntaxPolicy) {
	t.Helper()
	reader := referenceBindingReader{declarationCatalogReader: declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]source.Line{lines}}, opaque: opaque}
	names := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	tokens := SyntaxPolicy{}
	var catalog *source.DeclarationCatalog
	if snapshot {
		catalog = source.CompileDeclarationSnapshot(reader, names)
	} else {
		catalog = source.CompileDeclarations(reader, names)
	}
	if catalog == nil {
		t.Fatal("missing source catalog")
	}
	context := graph.NewContext(catalog)
	t.Cleanup(context.Release)
	return engine.NewCFGAuthorityWithSyntax(context, nil, tokens, EngineEmueraEM), names, tokens
}

func referenceBindingLines(texts ...string) []source.Line {
	out := make([]source.Line, len(texts))
	for i, text := range texts {
		out[i] = source.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	return out
}

func TestReferenceRanksAreSourceBound(t *testing.T) {
	lines := referenceBindingLines("@MAIN", "RETURN", "@USER_F(USER_A)", "#DIM REF USER_A", "#DIMS REF USER_B,0,0", "#DIM USER_C", "RETURN")
	for _, snapshot := range []bool{false, true} {
		authority, names, tokens := referenceBindingAuthority(t, lines, false, snapshot)
		function, ok := engine.CurrentSourceFunction(authority, "USER_F")
		if !ok {
			t.Fatal("source function unavailable")
		}
		ranks, ok := referenceRanksForAuthority(authority, "USER_F", function.CFG.FunctionIdentity, names, tokens)
		if !ok || len(ranks) != 2 || ranks["USER_A"] != 1 || ranks["USER_B"] != 2 {
			t.Fatalf("snapshot=%v: ranks=%#v, known=%v", snapshot, ranks, ok)
		}
		ranks["USER_A"] = 9
		again, ok := referenceRanksForAuthority(authority, "USER_F", function.CFG.FunctionIdentity, names, tokens)
		if !ok || again["USER_A"] != 1 {
			t.Fatalf("snapshot=%v: cached ranks were mutated: %#v", snapshot, again)
		}
		if _, ok := referenceRanksForAuthority(authority, "USER_F", "OTHER", names, tokens); ok {
			t.Fatal("different function identity accepted")
		}
	}
}
