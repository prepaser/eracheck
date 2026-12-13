package source

import (
	"testing"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type testReader struct {
	identities []string
	lines      [][]Line
}

func (r *testReader) FileCount() int { return len(r.lines) }
func (r *testReader) FileIdentity(file int) string {
	if file < 0 || file >= len(r.identities) {
		return ""
	}
	return r.identities[file]
}
func (r *testReader) FileLineCount(file int) int {
	if file < 0 || file >= len(r.lines) {
		return -1
	}
	return len(r.lines[file])
}
func (r *testReader) FileLine(file, line int) Line {
	if file < 0 || file >= len(r.lines) || line < 0 || line >= len(r.lines[file]) {
		return Line{}
	}
	return r.lines[file][line]
}

func TestCompileCopiesReaderAndIndexesRecords(t *testing.T) {
	reader := &testReader{
		identities: []string{"MAIN.ERB"},
		lines: [][]Line{{
			{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: "#DIM CONST LIMIT = 2", Active: true},
		}},
	}
	catalog := Compile(reader, pkpolicy.DefaultNamePolicy())
	if catalog == nil {
		t.Fatal("Compile returned nil")
	}
	if catalog.FileCount() != 1 || catalog.FileIdentity(0) != "MAIN.ERB" || catalog.FileLineCount(0) != 2 {
		t.Fatalf("catalog file metadata = %d, %q, %d", catalog.FileCount(), catalog.FileIdentity(0), catalog.FileLineCount(0))
	}
	if got := catalog.Headers("MAIN"); len(got) != 1 || got[0].Index != 0 {
		t.Fatalf("header index = %#v", got)
	}
	if got := catalog.Declarations(DeclarationConst, "MAIN", "LIMIT"); len(got) != 1 || got[0].Value != pkvalue.Constant(2) {
		t.Fatalf("declaration index = %#v", got)
	}
	digest, sourceDigest := catalog.Digest(), catalog.SourceDigest()
	reader.lines[0][0].Text = "changed"
	reader.lines[0][1].Text = "changed body"
	if catalog.FileLine(0, 0).Text != "@MAIN" || catalog.FileLine(0, 1).Text != "#DIM CONST LIMIT = 2" {
		t.Fatal("catalog retained reader backing storage")
	}
	if catalog.Digest() != digest || catalog.SourceDigest() != sourceDigest {
		t.Fatal("catalog digest changed after reader mutation")
	}
	file, ok := catalog.File("MAIN.ERB")
	if !ok {
		t.Fatal("catalog file lookup failed")
	}
	if len(file.Headers) != 1 || file.Headers[0].Name != "MAIN" ||
		len(file.Declarations) != 2 || file.Declarations[0].Kind != DeclarationConst || file.Declarations[0].Name != "LIMIT" || file.Declarations[0].Value != pkvalue.Constant(2) ||
		file.Declarations[1].Kind != DeclarationArray || len(file.Declarations[1].Dimensions) != 1 || file.Declarations[1].Dimensions[0] != 1 {
		t.Fatal("file snapshot lost indexed records")
	}
	file.Lines[0].Text = "tampered"
	if catalog.FileLine(0, 0).Text != "@MAIN" {
		t.Fatal("catalog exposed mutable line storage")
	}
}

func TestCompileRejectsDuplicateRequiredIDs(t *testing.T) {
	reader := &testReader{
		identities: []string{"MAIN.ERB"},
		lines: [][]Line{{
			{ID: 1, Text: "@MAIN", Active: true},
			{ID: 1, Text: "body", Active: true},
		}},
	}
	if Compile(reader, pkpolicy.DefaultNamePolicy()) != nil {
		t.Fatal("duplicate line IDs were accepted")
	}
}

func TestCatalogRetainsCommaHeadersAndDeclarationMetadata(t *testing.T) {
	reader := &testReader{identities: []string{"GLOBAL.ERH", "MAIN.ERB"}, lines: [][]Line{{
		{ID: 1, Line: 1, Text: "#DIMS GLOBAL TEXT", Active: true, Ambiguous: true},
	}, {
		{ID: 2, Line: 2, Text: "@F, ARG", Active: true},
		{ID: 3, Line: 3, Text: "#DIM A,2", Active: true, ConditionalDepth: 1},
		{ID: 4, Line: 4, Text: "#DIM CONST LIMIT = 2", Active: true, Ambiguous: true},
	}}}
	catalog := Compile(reader, pkpolicy.DefaultNamePolicy())
	if catalog == nil || len(catalog.Headers("F")) != 1 {
		t.Fatal("comma-separated header was not indexed")
	}
	global := catalog.Declarations(DeclarationGlobal, "", "TEXT")
	array := catalog.Declarations(DeclarationArray, "F", "A")
	constant := catalog.Declarations(DeclarationConst, "F", "LIMIT")
	if len(global) != 1 || !global[0].StringType || !global[0].Ambiguous ||
		len(array) != 1 || !array[0].Ambiguous || len(constant) != 1 || !constant[0].Ambiguous {
		t.Fatalf("declaration metadata changed: global=%+v array=%+v constant=%+v", global, array, constant)
	}
}

func TestCatalogPreservesSignificantIdentifierWhitespace(t *testing.T) {
	reader := &testReader{identities: []string{"GLOBAL.ERH", "MAIN.ERB"}, lines: [][]Line{{
		{ID: 1, Line: 1, Text: "#DIM ITEM,2", Active: true},
		{ID: 2, Line: 2, Text: "#DIM ITEM\u00a0,3", Active: true},
	}, {
		{ID: 3, Line: 3, Text: "@ROUTINE", Active: true},
		{ID: 4, Line: 4, Text: "@ROUTINE\u00a0", Active: true},
	}}}
	policy := pkpolicy.NamePolicy{Configured: true, Variables: pkpolicy.NameMatchExact, Functions: pkpolicy.NameMatchExact}
	catalog := Compile(reader, policy)
	if catalog == nil || len(catalog.Headers("ROUTINE")) != 1 || len(catalog.Headers("ROUTINE\u00a0")) != 1 {
		t.Fatal("significant function-name whitespace was removed")
	}
	for name, size := range map[string]int{"ITEM": 2, "ITEM\u00a0": 3} {
		items := catalog.Declarations(DeclarationArray, "", name)
		if len(items) != 1 || len(items[0].Dimensions) != 1 || items[0].Dimensions[0] != size {
			t.Fatalf("declaration %q lost its identity: %+v", name, items)
		}
	}
}

func TestReleaseInvalidatesCatalogAccessors(t *testing.T) {
	reader := &testReader{
		identities: []string{"MAIN.ERB"},
		lines:      [][]Line{{{ID: 1, Text: "@MAIN", Active: true}}},
	}
	catalog := Compile(reader, pkpolicy.DefaultNamePolicy())
	catalog.Release()
	if catalog.Digest() != "" || catalog.SourceDigest() != "" || catalog.FileCount() != 0 || catalog.Headers("MAIN") != nil {
		t.Fatal("released catalog remained readable")
	}
}

func TestAuthoritiesBindIndexedRecords(t *testing.T) {
	reader := &testReader{
		identities: []string{"MAIN.ERB"},
		lines: [][]Line{{
			{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: "#DIM CONST LIMIT = 2", Active: true},
		}},
	}
	declaration := Declaration{Kind: DeclarationConst, File: "MAIN.ERB", Index: 1, Line: 1, EndLine: 2, ID: 2, OwnerLine: 0, OwnerID: 1, OwnerSourceLine: 1, OwnerEndLine: 1, OwnerDigest: TextDigest("@MAIN"), Name: "LIMIT", Source: "#DIM CONST LIMIT = 2", Digest: TextDigest("#DIM CONST LIMIT = 2"), Scope: "MAIN", Value: pkvalue.Constant(2)}
	catalog := Compile(reader, pkpolicy.DefaultNamePolicy())
	if catalog == nil {
		t.Fatal("Compile returned nil")
	}
	declarationAuthority, ok := catalog.IssueDeclaration(declaration)
	if !ok || !declarationAuthority.Valid(declaration) {
		t.Fatal("valid declaration authority was rejected")
	}
	declaration.Source = "tampered"
	if declarationAuthority.Valid(declaration) {
		t.Fatal("declaration authority accepted a changed source")
	}
	header := catalog.Headers("MAIN")[0]
	headerAuthority, ok := catalog.IssueHeader(header)
	if !ok || !headerAuthority.Valid(header) {
		t.Fatal("valid header authority was rejected")
	}
	header.Text = "tampered"
	if headerAuthority.Valid(header) {
		t.Fatal("header authority accepted a changed source")
	}
}
