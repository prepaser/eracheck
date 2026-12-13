package lineage

import (
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestRuntimeFactCFGCacheKeepsIndependentGraphs(t *testing.T) {
	lines := []source.Line{
		{ID: 1, Line: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, Text: "PRINTL hello", Active: true},
		{ID: 3, Line: 3, Text: "RETURN", Active: true},
	}
	catalog := source.CompileDeclarationSnapshot(declarationCatalogReader{
		paths: []string{"MAIN.ERB"}, files: [][]source.Line{lines},
	})
	context := graph.NewContext(catalog)
	t.Cleanup(context.Release)
	authority := engine.NewCFGAuthority(context, nil, EngineEmueraEM)
	function, ok := engine.CurrentSourceFunction(authority, "MAIN")
	if !ok {
		t.Fatal("source function unavailable")
	}
	certificate := runtimeFactConservativeCFG(function.CFG)
	first, reachable := compileRuntimeFactCFG(certificate)
	if first == nil {
		t.Fatal("first graph unavailable")
	}
	offsets, targets, _ := first.CSR()
	emptyOffsets := make([]uint32, len(offsets))
	if !first.ReplaceCSR(emptyOffsets, nil) {
		t.Fatal("cannot refine first graph")
	}
	second, again := compileRuntimeFactCFG(certificate)
	if second == nil {
		t.Fatal("cached graph unavailable")
	}
	gotOffsets, gotTargets, _ := second.CSR()
	if !reflect.DeepEqual(offsets, gotOffsets) || !reflect.DeepEqual(targets, gotTargets) || !reflect.DeepEqual(reachable, again) {
		t.Fatal("cached graph was changed through a returned graph")
	}
	context.Release()
	if third, _ := compileRuntimeFactCFG(certificate); third != nil {
		t.Fatal("released authority reused cached graph")
	}
}
