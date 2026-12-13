package lineage

import (
	"crypto/sha256"
	"fmt"
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func setTestAuthority(t *testing.T, value int, main ...string) (*CFGAuthority, SummaryPostToken) {
	t.Helper()
	global := "#DIM GLOBAL TARGET"
	digest := sha256.Sum256([]byte(global))
	body := fmt.Sprintf("TARGET = %d", value)
	reader := cfgAuthorityReader{paths: []string{"GLOBAL.ERH", "MAIN.ERB"}, files: map[string][]proofsource.Line{"GLOBAL.ERH": {{ID: 10, Line: 1, EndLine: 1, Text: global, Active: true}}, "MAIN.ERB": {{ID: 1, Line: 1, EndLine: 1, Text: "@SET", Active: true}, {ID: 2, Line: 2, EndLine: 2, Text: "#FUNCTION", Active: true}, {ID: 3, Line: 3, EndLine: 3, Text: body, Active: true}, {ID: 4, Line: 4, EndLine: 4, Text: "RETURN", Active: true}}}}
	if len(main) != 0 {
		lines := reader.files["MAIN.ERB"]
		lines = append(lines, proofsource.Line{ID: 5, Line: 5, EndLine: 5, Text: "@MAIN", Active: true})
		for i, text := range main {
			line := uint32(i + 6)
			lines = append(lines, proofsource.Line{ID: uint64(line), Line: line, EndLine: line, Text: text, Active: true})
		}
		reader.files["MAIN.ERB"] = lines
	}
	catalog := proofsource.CompileDeclarationSnapshot(reader)
	if catalog == nil {
		t.Fatal("source catalog missing")
	}
	t.Cleanup(catalog.Release)
	authority := engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineCommon)
	function, ok := engine.CurrentSourceFunction(authority, "SET")
	if !ok {
		t.Fatal("SET source function missing")
	}
	declaration := proofsource.GlobalDeclaration{Identity: "GLOBAL.ERH:1", Source: global, SHA256: fmt.Sprintf("%x", digest)}
	declarationAuthority, ok := catalog.IssueGlobalDeclaration(declaration)
	if !ok {
		t.Fatal("global declaration authority missing")
	}
	declaration.SourceAuthority = &declarationAuthority
	function.GlobalDeclarations = []proofsource.GlobalDeclaration{declaration}
	function.ClaimEffects, function.ClaimMayReturn = summaryEffectEngine, true
	function.ClaimGlobalValues = map[string]Value{"TARGET": Constant(value)}
	verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
	for _, token := range verification.PostTokens {
		if token.CertifiesGlobal("SET", "TARGET", Constant(value)) {
			return authority, token
		}
	}
	t.Fatalf("TARGET post token missing for %d", value)
	return nil, SummaryPostToken{}
}

func selectorCallTestLineage(cfg CFGCertificate, token SummaryPostToken, value int) RuntimeFactLineageWitness {
	return RuntimeFactLineageWitness{CFG: cfg, Node: 1, Fact: "TARGET", Value: Constant(value), Transitions: []RuntimeFactTransition{{Node: 0, Call: &RuntimeFactCallWitness{Site: CallSiteWitness{Source: "CALL SET", Command: "CALL", Target: "SET"}, Fact: "TARGET", Value: Constant(value), Post: token, Revision: token.SourceRevision(), PostKind: RuntimeFactCallPostGlobal}}, {Node: 1, Preserve: true}}}
}

func TestSelectorBindingRejectsStaleCallPostAcrossAuthority(t *testing.T) {
	innerAuthority, innerToken := setTestAuthority(t, 0, "CALL SET", "IF CFLAG:TARGET:0 != 2")
	outerAuthority, outerToken := setTestAuthority(t, 1, "CALL SET", "IF CFLAG:TARGET:0 != 2")
	if innerToken.CertifiesGlobal("SET", "TARGET", Constant(1)) || outerToken.CertifiesGlobal("SET", "TARGET", Constant(0)) {
		t.Fatal("authority post tokens do not retain distinct TARGET values")
	}
	innerFunction, ok := engine.CurrentSourceFunction(innerAuthority, "MAIN")
	if !ok {
		t.Fatal("inner MAIN missing")
	}
	outerFunction, ok := engine.CurrentSourceFunction(outerAuthority, "MAIN")
	if !ok {
		t.Fatal("outer MAIN missing")
	}
	innerCFG := CFGCertificate{FunctionIdentity: innerFunction.CFG.FunctionIdentity, Profile: EngineCommon, Authority: innerAuthority, Nodes: []Node{{Source: "CALL SET"}, {Source: "IF CFLAG:TARGET:0 != 2"}}}
	outerCFG := CFGCertificate{FunctionIdentity: outerFunction.CFG.FunctionIdentity, Profile: EngineCommon, Authority: outerAuthority, Nodes: []Node{{Source: "CALL SET"}, {Source: "IF CFLAG:TARGET:0 != 2"}}}
	innerLineage := selectorCallTestLineage(innerCFG, innerToken, 0)
	if !VerifyRuntimeFactLineage(innerLineage) {
		t.Fatal("inner authority call-post lineage baseline was rejected")
	}
	staleOuterLineage := innerLineage
	staleOuterLineage.CFG = outerCFG
	if VerifyRuntimeFactLineage(staleOuterLineage) {
		t.Fatal("outer authority accepted inner call-post token")
	}
	binding := RuntimeSelectorBindingWitness{CFG: outerCFG, UseNode: 1, Fact: "$ARRAY:CFLAG:0:0", Selector: "TARGET", SelectorValue: Constant(0), SelectorLineage: innerLineage, SourceDigest: RuntimeSourceDigest(outerCFG)}
	if VerifyRuntimeSelectorBinding(binding) {
		t.Fatal("standalone selector binding accepted a stale call-post lineage from another authority")
	}
}
