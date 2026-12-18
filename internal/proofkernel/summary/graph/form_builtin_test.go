package graph_test

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type builtinReader struct {
	reader
	overrides []string
}

func (r *builtinReader) BuiltinOverrides() []string { return r.overrides }

func TestConstantFormBuiltinAuthority(t *testing.T) {
	names, tokens := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
	r := &builtinReader{reader: reader{{ID: 1, Line: 1, Text: "@MAIN", Active: true}}}
	base := source.CompileDeclarationSnapshot(r, names)
	a := graph.NewCFGAuthority(graph.NewContext(base), tokens, value.EngineCommon)
	if n, ok := graph.ConstantFormBuiltin(a, names, tokens, value.EngineCommon, "ABS", []int{-1}); !ok || n != 1 {
		t.Fatalf("ABS(-1) = %d, %v", n, ok)
	}
	for _, name := range []string{"RAND", "UNKNOWN"} {
		if _, ok := graph.ConstantFormBuiltin(a, names, tokens, value.EngineCommon, name, []int{1}); ok {
			t.Fatalf("%s was folded", name)
		}
	}
	r.overrides = []string{"abs"}
	custom := source.CompileDeclarationSnapshot(r, names)
	if base.SourceRevision() == custom.SourceRevision() {
		t.Fatal("custom builtins did not change the source revision")
	}
	b := graph.NewCFGAuthority(graph.NewContext(custom), tokens, value.EngineCommon)
	if _, ok := graph.ConstantFormBuiltin(b, names, tokens, value.EngineCommon, "ABS", []int{-1}); ok {
		t.Fatal("custom builtin was folded")
	}
	if _, ok := graph.ConstantFormBuiltin(a, names, tokens, value.EngineCommon, "ABS", []int{-1}); !ok {
		t.Fatal("snapshot changed with the reader")
	}
	r.overrides = []string{"SIGN"}
	live := source.CompileDeclarations(r, names)
	c := graph.NewCFGAuthority(graph.NewContext(live), tokens, value.EngineCommon)
	if _, ok := graph.ConstantFormBuiltin(c, names, tokens, value.EngineCommon, "ABS", []int{-1}); !ok {
		t.Fatal("unrelated custom builtin blocked ABS")
	}
	r.overrides = []string{"ABS"}
	if _, ok := graph.ConstantFormBuiltin(c, names, tokens, value.EngineCommon, "ABS", []int{-1}); ok {
		t.Fatal("changed live builtin configuration retained authority")
	}
}
