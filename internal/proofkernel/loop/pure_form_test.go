package loop

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestSourceReadOnlySnapshot(t *testing.T) {
	texts := []string{"@F(ARG)", "#FUNCTION", "RETURNF ARG + 1"}
	lines := make(gateSourceReader, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Text: text, Active: true}
	}
	catalog := source.CompileDeclarations(lines, policy.DefaultNamePolicy())
	s := CompileSource("test.erb", lines)
	context := NewContext(catalog)
	if !s.AttachContext(context) || !s.certifiesReadOnlyFunction("F", 1) {
		t.Fatal("read-only function rejected")
	}
	if s.certifiesReadOnlyFunction("F", 0) {
		t.Fatal("wrong arity accepted")
	}
	context.Release()
	if s.certifiesReadOnlyFunction("F", 1) {
		t.Fatal("released context accepted cached function")
	}
}

func TestPureFormSource(t *testing.T) {
	texts := []string{"@F(ARG)", "#FUNCTIONS", "RETURNF value %ARG%"}
	lines := make(gateSourceReader, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Text: text, Active: true}
	}
	catalog := source.CompileDeclarationSnapshot(lines, policy.DefaultNamePolicy())
	s := CompileSource("test.erb", lines)
	if !s.AttachContext(NewContext(catalog)) || !s.certifiesPureFormFunctionDepth("F", 1, 1) {
		t.Fatal("pure formatted function rejected")
	}
	if s.certifiesPureFormFunctionDepth("F", 0, 1) {
		t.Fatal("wrong arity accepted")
	}
}
