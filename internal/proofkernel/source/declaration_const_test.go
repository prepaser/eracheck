package source

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type declarationReader struct {
	paths []string
	files [][]Line
}

func (r declarationReader) FileCount() int { return len(r.files) }

func (r declarationReader) FileIdentity(file int) string {
	if file < 0 || file >= len(r.paths) {
		return ""
	}
	return r.paths[file]
}

func (r declarationReader) FileLineCount(file int) int {
	if file < 0 || file >= len(r.files) {
		return -1
	}
	return len(r.files[file])
}

func (r declarationReader) FileLine(file, line int) Line {
	if file < 0 || file >= len(r.files) || line < 0 || line >= len(r.files[file]) {
		return Line{}
	}
	return r.files[file][line]
}

func declarationPolicy() policy.NamePolicy {
	return policy.NamePolicy{Variables: policy.NameMatchFold, Functions: policy.NameMatchFold, Labels: policy.NameMatchFold, Configured: true}
}

func TestConstDeclarationAuthorityBindsSourceScopeAndMutation(t *testing.T) {
	reader := declarationReader{paths: []string{"GLOBAL.ERH", "MAIN.ERB"}, files: [][]Line{{
		{ID: 1, Text: "#DIM CONST GLOBAL = 3", Active: true},
	}, {
		{ID: 2, Text: "@MAIN", Active: true},
		{ID: 3, Text: "#DIM CONST LOCAL = 4", Active: true},
	}}}
	catalog := CompileDeclarations(reader, declarationPolicy())
	global, ok := catalog.IssueConstDeclaration("", "GLOBAL", value.Constant(3))
	if !ok || !global.valid(catalog, "", "GLOBAL", value.Constant(3)) {
		t.Fatal("global source declaration was not authorized")
	}
	local, ok := catalog.IssueConstDeclaration("MAIN", "LOCAL", value.Constant(4))
	if !ok || !local.valid(catalog, "MAIN", "LOCAL", value.Constant(4)) {
		t.Fatal("scoped source declaration was not authorized")
	}
	if local.valid(catalog, "OTHER", "LOCAL", value.Constant(4)) || local.valid(catalog, "MAIN", "LOCAL", value.Constant(5)) {
		t.Fatal("mutated or cross-scope declaration was authorized")
	}
	reader.files[1][1].Text = "#DIM CONST LOCAL = 5"
	if local.valid(catalog, "MAIN", "LOCAL", value.Constant(4)) {
		t.Fatal("source mutation retained declaration authority")
	}
	catalog.Release()
	if global.valid(catalog, "", "GLOBAL", value.Constant(3)) {
		t.Fatal("released catalog retained declaration authority")
	}
}
func TestConstDeclarationAuthorityRejectsDuplicateAndAmbiguousScope(t *testing.T) {
	policy := declarationPolicy()
	duplicate := CompileDeclarations(declarationReader{
		paths: []string{"A.ERH", "B.ERH"},
		files: [][]Line{{{ID: 1, Text: "#DIM CONST VALUE = 1", Active: true}}, {{ID: 2, Text: "#DIM CONST VALUE = 1", Active: true}}},
	}, policy)
	if _, ok := duplicate.IssueConstDeclaration("", "VALUE", value.Constant(1)); ok {
		t.Fatal("duplicate declaration received source authority")
	}
	ambiguous := CompileDeclarations(declarationReader{
		paths: []string{"MAIN.ERB"},
		files: [][]Line{{
			{ID: 1, Text: "@MAIN", Active: true},
			{ID: 2, Text: "#DIM CONST VALUE = 1", Active: true, ConditionalDepth: 1},
		}},
	}, policy)
	if _, ok := ambiguous.IssueConstDeclaration("MAIN", "VALUE", value.Constant(1)); ok {
		t.Fatal("conditional declaration received source authority")
	}
}
func TestConstDeclarationAuthorityBindsPhysicalLineMetadata(t *testing.T) {
	reader := declarationReader{paths: []string{"MAIN.ERB"}, files: [][]Line{{
		{ID: 1, Line: 10, EndLine: 11, Text: "@MAIN", Active: true},
		{ID: 2, Line: 12, EndLine: 13, Text: "#DIM CONST LIMIT = 3", Active: true},
	}}}
	catalog := CompileDeclarations(reader, declarationPolicy())
	authority, ok := catalog.IssueConstDeclaration("MAIN", "LIMIT", value.Constant(3))
	if !ok || !authority.valid(catalog, "MAIN", "LIMIT", value.Constant(3)) {
		t.Fatal("constant source declaration was not authorized")
	}
	reader.files[0][1].Line++
	if authority.valid(catalog, "MAIN", "LIMIT", value.Constant(3)) {
		t.Fatal("changed declaration line retained authority")
	}
	reader.files[0][1].Line--
	reader.files[0][1].EndLine++
	if authority.valid(catalog, "MAIN", "LIMIT", value.Constant(3)) {
		t.Fatal("changed declaration end line retained authority")
	}
	reader.files[0][1].EndLine--
	reader.files[0][0].Line++
	if authority.valid(catalog, "MAIN", "LIMIT", value.Constant(3)) {
		t.Fatal("changed owner line retained authority")
	}
}
func TestConstDeclarationAuthorityRejectsInactiveCurrentLines(t *testing.T) {
	reader := declarationReader{paths: []string{"MAIN.ERH"}, files: [][]Line{{
		{ID: 1, Line: 1, Text: "#DIM CONST LIMIT = 3", Active: true},
	}}}
	catalog := CompileDeclarations(reader, declarationPolicy())
	authority, ok := catalog.IssueConstDeclaration("", "LIMIT", value.Constant(3))
	if !ok {
		t.Fatal("constant source declaration was not authorized")
	}
	for _, mutate := range []func(*Line){
		func(line *Line) { line.Active = false },
		func(line *Line) { line.Ambiguous = true },
		func(line *Line) { line.ConditionalDepth = 1 },
	} {
		reader.files[0][0] = Line{ID: 1, Line: 1, Text: "#DIM CONST LIMIT = 3", Active: true}
		mutate(&reader.files[0][0])
		if authority.valid(catalog, "", "LIMIT", value.Constant(3)) {
			t.Fatal("changed constant declaration retained authority")
		}
	}
}
