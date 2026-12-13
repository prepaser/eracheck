package certificate

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"sync"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type variableShapeTestReader struct{ lines []proofsource.Line }

func (r variableShapeTestReader) FileCount() int                        { return 1 }
func (r variableShapeTestReader) FileIdentity(int) string               { return "main.erb" }
func (r variableShapeTestReader) FileLineCount(int) int                 { return len(r.lines) }
func (r variableShapeTestReader) FileLine(_, line int) proofsource.Line { return r.lines[line] }

func TestVariableShapeCatalogBuildsOnDemand(t *testing.T) {
	policy := pkpolicy.DefaultNamePolicy()
	reader := variableShapeTestReader{lines: []proofsource.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#DIM CONST USER_C = ABS(0)", Active: true},
	}}
	catalog := proofsource.CompileDeclarationSnapshot(reader, policy)
	if catalog == nil {
		t.Fatal("source catalog not compiled")
	}
	context := &SourceAuthorities{
		Reader: model.NewIRBuilder(nil).Reader(), NamePolicy: policy,
		SyntaxPolicy: pkpolicy.DefaultSyntaxPolicy(), Profile: pkvalue.EngineEmueraEM,
		CfgAuthority: &graph.CFGAuthority{},
	}
	context.BindVariableShapeCatalog(catalog, true)
	if context.variableShapes == nil || context.variableShapes.index != nil {
		t.Fatal("shape index built before it was requested")
	}
	var wait sync.WaitGroup
	for range 8 {
		wait.Go(func() {
			capability, known := context.CertificateVariableShape("MAIN", "USER_C")
			if !known || !capability.IsConstant() || capability.CatalogDigest() != catalog.SourceIndex().SourceDigest() || capability.CatalogDigest() != catalog.SourceRevision() {
				t.Errorf("unavailable or mismatched capability: known=%v", known)
			}
		})
	}
	wait.Wait()
	if context.variableShapes.index == nil {
		t.Fatal("shape index was not built")
	}
	context.BindVariableShapeCatalog(catalog, false)
	if _, known := context.CertificateVariableShape("MAIN", "USER_C"); known {
		t.Fatal("incomplete source set produced a capability")
	}
	catalog.Release()
}
