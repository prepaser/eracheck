package claims

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestFormIssuerRequiresCatalogAuthorityForConstants(t *testing.T) {
	policy := declarationCatalogPolicy()
	reader := declarationCatalogReader{paths: []string{"GLOBAL.ERH"}, files: [][]proofsource.Line{{
		{ID: 1, Line: 1, EndLine: 1, Text: `#DIMS CONST TARGET = "STOP"`, Active: true},
	}}}
	catalog := proofsource.CompileDeclarations(reader, policy)
	authority, ok := catalog.IssueConstDeclaration("", "TARGET", String("STOP"))
	if !ok {
		t.Fatal("missing source declaration authority")
	}
	facts := []FormFact{{Name: "TARGET", Value: String("STOP"), Auth: "source-v1", Present: true}}
	base := FormTargetWitness{
		CFG:  CFGCertificate{NamePolicy: policy, Nodes: []Node{{Source: "CALLFORM {TARGET}"}}},
		Node: 0, Target: "STOP", Profile: EngineCommon, Facts: facts,
		Context: graph.NewContext(catalog), RequireSourceDeclarations: true, ConstAuthorities: []proofsource.ConstDeclarationAuthority{authority},
	}
	if IssueFormTargetProof(base) == nil {
		t.Fatal("source-authorized FORM proof was rejected")
	}
	base.ConstAuthorities = nil
	base.Constants = []MutationDeclaration{{Name: "TARGET", Source: `#DIMS CONST TARGET = "STOP"`}}
	if IssueFormTargetProof(base) != nil {
		t.Fatal("self-supplied declaration was accepted in source-authority mode")
	}
}
