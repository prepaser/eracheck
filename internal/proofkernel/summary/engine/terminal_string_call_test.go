package engine

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestStringCall(t *testing.T) {
	names := policy.NamePolicy{Configured: true, Variables: policy.NameMatchFold, Functions: policy.NameMatchFold, Labels: policy.NameMatchFold}
	texts := []string{"@TEXT(S,N)", "#FUNCTIONS", "#DIMS S", "#DIM N", "RETURNF S"}
	lines := make([]proofsource.Line, len(texts))
	for i, text := range texts {
		lines[i] = proofsource.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
	context := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader, names))
	defer context.Release()
	authority := NewCFGAuthority(context, nil)
	outcome := CallMethod(authority, "TEXT", []Value{String("hello"), Constant(2)}, nil)
	result := outcome.Value.Text
	if outcome.Completion != expr.CompletionNormal || result != "hello" {
		t.Fatalf("outcome = %+v, result = %q", outcome, result)
	}
}
