package flow

import (
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"

	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/frontend"
)

func TestParseFileBuildsLocatedIR(t *testing.T) {
	path := filepath.Join(t.TempDir(), "main.erb")
	if err := os.WriteFile(path, []byte("\xef\xbb\xbf@FOO\nPRINT 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := projectIR{
		result:             &flowproof.WorkResult{},
		dynamicExpressions: flowir.NewExprArena(),
		sources:            map[string]flowir.Source{},
		functions:          map[string]flowir.Function{},
		macros:             map[string]string{},
		variableSizes:      map[string][]int{},
		aliases:            map[string]map[string]int{},
		globalDecls:        map[string]flowir.GlobalDecl{},
	}

	loaded, err := frontend.Load(frontend.Request{Root: path})
	if err != nil || len(loaded.Project.Sources()) != 1 {
		t.Fatalf("load source: %#v, %v", loaded, err)
	}
	source, ok := p.ParseFile(loaded.Project.Sources()[0])
	if !ok {
		t.Fatal("parseFile failed")
	}
	if source.Path != path || source.Encoding != flowir.SourceEncoding("utf-8") {
		t.Fatalf("source = %#v", source)
	}
	if source.LineCount() != 2 {
		t.Fatalf("lines = %d, want 2", source.LineCount())
	}
	if source.Line(0).Location() != (flowir.Location{File: path, Line: 1, Column: 1}) {
		t.Fatalf("function location = %#v", source.Line(0).Location())
	}
	if source.Line(1).Statement().Command != "PRINT" || source.Line(1).Location().Line != 2 {
		t.Fatalf("statement = %#v at %#v", source.Line(1).Statement(), source.Line(1).Location())
	}
	function, ok := source.Function(0)
	if !ok || source.FunctionCount() != 1 || function.Name != "FOO" || function.End-function.Declaration-1 != 1 {
		t.Fatalf("functions = %#v", source)
	}
}
