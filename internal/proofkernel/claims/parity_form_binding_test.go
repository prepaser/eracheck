package claims

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"

	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type formCatalogReader struct {
	paths []string
	files map[string][]proofsource.Line
}

func (r formCatalogReader) FileCount() int               { return len(r.paths) }
func (r formCatalogReader) FileIdentity(file int) string { return r.paths[file] }
func (r formCatalogReader) FileLineCount(file int) int   { return len(r.files[r.paths[file]]) }
func (r formCatalogReader) FileLine(file, line int) proofsource.Line {
	return r.files[r.paths[file]][line]
}

func TestFormProofUsesTargetNamespace(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchExact, Labels: NameMatchFold, Configured: true}
	facts := []FormFact{{Name: "TARGET", Value: String("foo"), Auth: "fixture", Present: true}}
	proof := issueConstantFormProof(t, "GOTOFORM", "%TARGET%", "FOO", facts, policy)
	if proof == nil || !application.VerifyFormTargetProofIn(policy2.NameLabels, "%TARGET%", "FOO", proof, policy) {
		t.Fatal("folded label target was not certified")
	}
	if application.VerifyFormTargetProof("%TARGET%", "FOO", proof, policy) {
		t.Fatal("label authority was reused as a function target")
	}
}

func TestFormProofRejectsAnotherFunctionWithIdenticalBody(t *testing.T) {
	cfg := CFGCertificate{FunctionIdentity: "fixture.ERB:1:@FIRST", Nodes: []Node{{Source: "CALLFORM {TARGET}"}}}
	facts := []FormFact{{Name: "TARGET", Value: String("STOP"), Auth: "fixture", Present: true}}
	proof := issueConstantFormProofInCFG(t, cfg, 0, "STOP", facts, []MutationDeclaration{{Name: "TARGET", Source: `#DIMS CONST TARGET = "STOP"`}})
	if proof == nil {
		t.Fatal("source proof was not issued")
	}
	cfg.Nodes[0].Target, cfg.Nodes[0].DynamicTarget, cfg.Nodes[0].FormTarget = "STOP", true, proof.Binding()
	if !engine.AuthenticatedNodes(cfg)[0].DynamicTarget {
		t.Fatal("original function rejected its target")
	}
	cfg.FunctionIdentity = "fixture.ERB:5:@SECOND"
	if engine.AuthenticatedNodes(cfg)[0].DynamicTarget {
		t.Fatal("another function borrowed its target authority")
	}
	if application.VerifyCallSite(application.CallSiteWitness{Source: cfg.Nodes[0].Source, Command: "CALLFORM", Target: "STOP", Form: proof, FunctionIdentity: cfg.FunctionIdentity}) {
		t.Fatal("another function borrowed its call-site authority")
	}
}

func TestFormProofRejectsForgedFactOrigin(t *testing.T) {
	facts := []FormFact{{Name: "TARGET", Value: String("FORGED"), Auth: "anything", Present: true}}
	proof := application.NewFormTargetProof("{TARGET}", "FORGED", facts)
	if application.VerifyFormTargetProof("{TARGET}", "FORGED", proof) {
		t.Fatal("nonempty auth text granted source authority")
	}
	if IssueFormTargetProof(FormTargetWitness{CFG: CFGCertificate{Nodes: []Node{{Source: "CALLFORM {TARGET}"}}}, Node: 0, Target: "FORGED", Facts: facts}) != nil {
		t.Fatal("a fact without a source origin was certified")
	}
}

func TestFormIssuerAuthenticatesProfileAndBuiltinAbsenceFacts(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	reader := formCatalogReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{
		"MAIN.ERB": {{ID: 1, Text: "@MAIN", Active: true}},
	}}
	catalog := proofsource.CompileDeclarations(reader, policy)
	authority := engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineEmueraEM)
	facts := []FormFact{
		{Name: "$DISABLED:TOUPPER", Auth: "absent", Present: false},
		{Name: "$FUNC:TOUPPER", Auth: "absent", Present: false},
		{Name: "$PROFILE:EMUERA-EM", Value: Constant(1), Auth: "profile", Present: true},
		{Name: "$PUREFUNC:TOUPPER", Auth: "absent", Present: false},
		{Name: "$SUMMARY:TOUPPER", Auth: "absent", Present: false},
	}
	witness := FormTargetWitness{
		CFG:  CFGCertificate{Nodes: []Node{{Source: `CALLFORM %TOUPPER("gone")%`}}, NamePolicy: policy, Authority: authority},
		Node: 0, Target: "GONE", Profile: EngineEmueraEM, Facts: facts,
	}
	proof := IssueFormTargetProof(witness)
	if proof == nil || !application.VerifyFormTargetProofWithProfile(`%TOUPPER("gone")%`, "GONE", proof, EngineEmueraEM, policy) {
		t.Fatal("builtin FORM result was rejected despite source-backed absence facts")
	}
	overrideReader := formCatalogReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{
		"MAIN.ERB": {{ID: 1, Text: "@TOUPPER", Active: true}},
	}}
	override := witness
	override.CFG.Authority = engine.NewCFGAuthority(graph.NewContext(proofsource.CompileDeclarations(overrideReader, policy)), nil, EngineEmueraEM)
	if IssueFormTargetProof(override) != nil {
		t.Fatal("builtin FORM proof ignored a source-defined function override")
	}
}

func TestFormContextRequiresItsSourceHeader(t *testing.T) {
	witness := FormTargetWitness{
		CFG:    CFGCertificate{FunctionIdentity: "fixture.ERB:1:@MAIN", Nodes: []Node{{Source: "CALLFORM %GETDOINGFUNCTION()%"}}},
		Header: "@MAIN", Node: 0, Target: "MAIN",
		Facts: []FormFact{{Name: "$CONTEXT:FUNCTION", Value: String("MAIN"), Auth: "context", Present: true}},
	}
	if IssueFormTargetProof(witness) == nil {
		t.Fatal("matching source header did not certify context")
	}
	witness.Header, witness.Target, witness.Facts[0].Value = "@OTHER", "OTHER", String("OTHER")
	if IssueFormTargetProof(witness) != nil {
		t.Fatal("a forged header certified another function's context")
	}
}
