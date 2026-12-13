package claims

import (
	"sort"
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type declarationCatalogReader struct {
	paths []string
	files [][]proofsource.Line
}

func (r declarationCatalogReader) FileCount() int { return len(r.files) }

func (r declarationCatalogReader) FileIdentity(file int) string {
	if file < 0 || file >= len(r.paths) {
		return ""
	}
	return r.paths[file]
}

func (r declarationCatalogReader) FileLineCount(file int) int {
	if file < 0 || file >= len(r.files) {
		return -1
	}
	return len(r.files[file])
}

func (r declarationCatalogReader) FileLine(file, line int) proofsource.Line {
	if file < 0 || file >= len(r.files) || line < 0 || line >= len(r.files[file]) {
		return proofsource.Line{}
	}
	return r.files[file][line]
}

func declarationCatalogPolicy() NamePolicy {
	return NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
}

type forExecutionTestCatalogReader struct {
	paths []string
	files map[string][]proofsource.Line
}

func (r forExecutionTestCatalogReader) FileCount() int { return len(r.paths) }

func (r forExecutionTestCatalogReader) FileIdentity(file int) string { return r.paths[file] }

func (r forExecutionTestCatalogReader) FileLineCount(file int) int {
	return len(r.files[r.paths[file]])
}

func (r forExecutionTestCatalogReader) FileLine(file, line int) proofsource.Line {
	return r.files[r.paths[file]][line]
}

func newForExecutionTestCatalog(t *testing.T, files map[string][]proofsource.Line) *proofsource.DeclarationCatalog {
	t.Helper()
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	catalog := proofsource.CompileDeclarations(forExecutionTestCatalogReader{paths: paths, files: files})
	if catalog == nil {
		t.Fatal("failed to compile test source catalog")
	}
	return catalog
}

func shadowAuthority(t *testing.T, policy NamePolicy, function string) *CFGAuthority {
	t.Helper()
	lines := []proofsource.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "@" + function + "(ARG)", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "#FUNCTION", Active: true},
		{ID: 4, Line: 4, EndLine: 4, Text: "RETURNF 1", Active: true},
	}
	catalog := proofsource.CompileDeclarations(declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{lines}}, policy)
	if catalog == nil {
		t.Fatal("failed to compile shadow source catalog")
	}
	return engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineEmueraEM)
}
