package source

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestGlobalDeclarationRegion(t *testing.T) {
	lines := []Line{
		{ID: 1, Line: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, Text: "#DIM GLOBAL EARLY", Active: true},
		{ID: 3, Line: 3, Text: "PRINT X", Active: true},
		{ID: 4, Line: 4, Text: "#DIM GLOBAL LATE", Active: true},
	}
	defs := readForSourceGlobals(len(lines), func(i int) Line { return lines[i] }, policy.DefaultNamePolicy(), false)
	if len(defs) != 1 || defs[0].name != "EARLY" || defs[0].ambiguous {
		t.Fatalf("unexpected global declarations: %#v", defs)
	}
	lines[2].ConditionalDepth = 1
	defs = readForSourceGlobals(len(lines), func(i int) Line { return lines[i] }, policy.DefaultNamePolicy(), false)
	if len(defs) != 2 || !defs[1].ambiguous {
		t.Fatalf("conditional command did not taint declarations: %#v", defs)
	}
}

func TestFunctionShadowNamesDetached(t *testing.T) {
	a := FunctionShadowAuthority{names: []string{"FIRST"}}
	names := a.Names()
	names[0] = "CHANGED"
	if a.Names()[0] != "FIRST" {
		t.Fatal("Names exposed authority storage")
	}
}

type declarationMapReader struct {
	paths []string
	files map[string][]Line
}

func (r declarationMapReader) FileCount() int               { return len(r.paths) }
func (r declarationMapReader) FileIdentity(file int) string { return r.paths[file] }
func (r declarationMapReader) FileLineCount(file int) int   { return len(r.files[r.paths[file]]) }
func (r declarationMapReader) FileLine(file, line int) Line { return r.files[r.paths[file]][line] }
func TestGlobalDeclarationAuthorityPreservesIndexedDeclarationMetadata(t *testing.T) {
	reader := declarationMapReader{
		paths: []string{"GLOBAL.ERH", "MAIN.ERB"},
		files: map[string][]Line{
			"GLOBAL.ERH": {
				{ID: 1, Line: 1, EndLine: 1, Text: "#DIM GLOBAL NUMBERS,2", Active: true},
				{ID: 2, Line: 2, EndLine: 2, Text: "#DIMS GLOBAL LABELS,2", Active: true},
			},
			"MAIN.ERB": {
				{ID: 10, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
				{ID: 11, Line: 2, EndLine: 2, Text: "#DIM GLOBAL LOCAL_NUMBERS,2", Active: true},
			},
		},
	}
	catalog := CompileDeclarations(reader)
	if catalog == nil {
		t.Fatal("source catalog was not compiled")
	}
	t.Cleanup(catalog.Release)
	for _, test := range []struct {
		name, identity, source string
	}{
		{"numeric global array", "GLOBAL.ERH:1", "#DIM GLOBAL NUMBERS,2"},
		{"string global array", "GLOBAL.ERH:2", "#DIMS GLOBAL LABELS,2"},
		{"scoped global array", "MAIN.ERB:2", "#DIM GLOBAL LOCAL_NUMBERS,2"},
	} {
		t.Run(test.name, func(t *testing.T) {
			declaration := GlobalDeclaration{Identity: test.identity, Source: test.source, SHA256: TextDigest(test.source)}
			authority, ok := catalog.IssueGlobalDeclaration(declaration)
			if !ok || !authority.Valid(declaration) {
				t.Fatalf("global declaration authority rejected indexed metadata: ok=%v", ok)
			}
		})
	}
}

func TestGlobalDeclarationPlacement(t *testing.T) {
	lines := []Line{
		{ID: 1, Line: 1, Text: "#DIM ROOT", Active: true},
		{ID: 2, Line: 2, Text: "@FIRST", Active: true},
		{ID: 3, Line: 3, Text: "IGNORED", Active: false},
		{ID: 4, Line: 4, Text: "#DIM GLOBAL HEADER", Active: true},
		{ID: 5, Line: 5, Text: "$LABEL", Active: true},
		{ID: 6, Line: 6, Text: "#DIM GLOBAL LATE", Active: true},
		{ID: 7, Line: 7, Text: "@SECOND", Active: true},
		{ID: 8, Line: 8, Text: "POSSIBLE", Ambiguous: true},
		{ID: 9, Line: 9, Text: "#DIM CHARADATA UNCERTAIN,2", Active: true},
		{ID: 10, Line: 10, Text: "RETURN", Active: true},
		{ID: 11, Line: 11, Text: "#DIM GLOBAL AFTER", Active: true},
	}
	got := readForSourceGlobals(len(lines), func(i int) Line { return lines[i] }, policy.DefaultNamePolicy(), true)
	if len(got) != 3 || got[0].name != "ROOT" || got[0].ambiguous || got[1].name != "HEADER" || got[1].ambiguous || got[2].name != "UNCERTAIN" || !got[2].ambiguous {
		t.Fatalf("global definitions = %#v", got)
	}
	got = readForSourceGlobals(len(lines), func(i int) Line { return lines[i] }, policy.DefaultNamePolicy(), false)
	if len(got) != 2 || got[0].name != "HEADER" || got[1].name != "UNCERTAIN" || !got[1].ambiguous {
		t.Fatalf("ERB global definitions = %#v", got)
	}
	for _, test := range []struct {
		name, boundary string
		count          int
	}{
		{"space", " \t", 1},
		{"comment", " \t; comment", 1},
		{"nbsp", "\u00a0", 0},
		{"nbsp-comment", "\u00a0; comment", 0},
		{"nbsp-directive", "\u00a0#DIM UNUSED", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			lines := []Line{
				{ID: 1, Line: 1, Text: "@MAIN", Active: true},
				{ID: 2, Line: 2, Text: test.boundary, Active: true},
				{ID: 3, Line: 3, Text: "#DIM GLOBAL VALUE", Active: true},
			}
			got := readForSourceGlobals(len(lines), func(i int) Line { return lines[i] }, policy.DefaultNamePolicy(), false)
			if len(got) != test.count {
				t.Fatalf("definitions after %q = %#v", test.boundary, got)
			}
		})
	}
}
