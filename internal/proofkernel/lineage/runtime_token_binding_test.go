package lineage

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func currentTestAuthority(t *testing.T) (*CFGAuthority, SummaryFunction) {
	t.Helper()
	reader := cfgAuthorityReader{
		paths: []string{"MAIN.ERB"},
		files: map[string][]proofsource.Line{"MAIN.ERB": {
			{ID: 1, Line: 1, EndLine: 1, Text: "@SAFE", Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: "#FUNCTION", Active: true},
			{ID: 3, Line: 3, EndLine: 3, Text: "RETURN", Active: true},
		}},
	}
	catalog := proofsource.CompileDeclarationSnapshot(reader)
	if catalog == nil {
		t.Fatal("current source catalog missing")
	}
	t.Cleanup(catalog.Release)
	authority := engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineCommon)
	if available, known := authority.Resolve(NameFunctions, "SAFE"); !known || !available {
		t.Fatalf("SAFE authority = %v/%v", available, known)
	}
	function, ok := engine.CurrentSourceFunction(authority, "SAFE")
	if !ok {
		t.Fatal("current SAFE definition missing")
	}
	function.ClaimEffects = summaryEffectEngine
	function.ClaimMayReturn = true
	return authority, function
}

func TestCallPreservationCacheBindsFormFacts(t *testing.T) {
	authority, function := currentTestAuthority(t)
	token := VerifySummaryClaims([]SummaryFunction{function}, nil)["SAFE"].Preservation
	witness := RuntimeFactCallPreserveWitness{
		Site: CallSiteWitness{Source: "CALLFORM %TARGET%", Command: "CALLFORM", Target: "SAFE", Authority: authority, NamePolicy: authority.Context().NamePolicy(),
			Form: &application.FormTargetProof{Facts: []application.FormFact{{Name: "TARGET", Value: String("SAFE"), Auth: "fact", Present: true}}}},
		Fact: "VALUE", Token: token, Revision: token.SourceRevision(),
	}
	_, before, ok := runtimeCallPreservationCacheFor(witness)
	if !ok {
		t.Fatal("valid evidence was not eligible for caching")
	}
	witness.Site.Form.Facts[0].Value = String("OTHER")
	_, after, ok := runtimeCallPreservationCacheFor(witness)
	if !ok || before == after {
		t.Fatal("changed FORM fact reused the cache key")
	}
}

func TestRuntimePreservationBindsCurrentDebugSummary(t *testing.T) {
	authority, function := currentTestAuthority(t)
	function.Debug = true
	function.RequestCapability = true
	claim := VerifySummaryClaims([]SummaryFunction{function}, nil)["SAFE"]
	if claim.Capability == nil || !claim.Preservation.Valid() {
		t.Fatal("debug summary was not issued")
	}
	authority = engine.NewCFGAuthority(authority.Context(), map[string]SummaryCallCapability{
		"SAFE": {Capability: claim.Capability, Revision: claim.Preservation.SourceRevision(), Debug: true},
	}, EngineCommon)
	witness := RuntimeFactCallPreserveWitness{
		Site: CallSiteWitness{Source: "CALL SAFE", Command: "CALL", Target: "SAFE", Authority: authority},
		Fact: "VALUE", Token: claim.Preservation, Revision: claim.Preservation.SourceRevision(),
	}
	if !VerifyRuntimeFactCallPreservation(witness) {
		t.Fatal("current debug preservation token was rejected")
	}
	replacement := engine.NewCFGAuthority(authority.Context(), map[string]SummaryCallCapability{
		"SAFE": {Capability: claim.Capability, Revision: claim.Preservation.SourceRevision(), Debug: false},
	}, EngineCommon)
	*authority = *replacement
	if VerifyRuntimeFactCallPreservation(witness) {
		t.Fatal("debug token crossed a non-debug source context")
	}
}

func TestRuntimePreservationRejectsStaleCalleeAgainstCurrentAuthority(t *testing.T) {
	authority, current := currentTestAuthority(t)
	old := preservationSummaryFunction("SAFE", "RETURN")
	oldToken := VerifySummaryClaims([]SummaryFunction{old}, nil)["SAFE"].Preservation
	if !oldToken.Valid() {
		t.Fatal("old token was not issued")
	}
	witness := RuntimeFactCallPreserveWitness{
		Site: CallSiteWitness{Source: "CALL SAFE", Command: "CALL", Target: "SAFE", Authority: authority},
		Fact: "VALUE", Token: oldToken, Revision: oldToken.SourceRevision(),
	}
	if VerifyRuntimeFactCallPreservation(witness) {
		t.Fatal("stale preservation token crossed current authority")
	}
	currentClaim := VerifySummaryClaims([]SummaryFunction{current}, nil)["SAFE"]
	if !currentClaim.Preservation.Valid() {
		t.Fatalf("current source did not issue preservation token: fields=%v calls=%v source=%+v", currentClaim.Fields, currentClaim.CallClaims, current)
	}
	witness.Token = currentClaim.Preservation
	witness.Revision = witness.Token.SourceRevision()
	if !VerifyRuntimeFactCallPreservation(witness) {
		t.Fatal("current preservation token was rejected")
	}
	if !VerifyRuntimeFactCallPreservation(witness) {
		t.Fatal("cached preservation token was rejected")
	}
	altered := witness
	altered.Site.Source = "CALL OTHER"
	if VerifyRuntimeFactCallPreservation(altered) {
		t.Fatal("changed call source reused a cached preservation")
	}
	altered = witness
	altered.Revision.SHA256 = strings.Repeat("0", 64)
	if VerifyRuntimeFactCallPreservation(altered) {
		t.Fatal("changed revision reused a cached preservation")
	}
}

func TestRuntimePostRejectsStaleCalleeAgainstCurrentAuthority(t *testing.T) {
	authority, _ := currentTestAuthority(t)
	global := "#DIM GLOBAL VALUE"
	digest := sha256.Sum256([]byte(global))
	old := SummaryFunction{
		Name: "SAFE", Header: "@SAFE", Profile: EngineCommon,
		CFG: SummaryFunctionCFGForTokenTest(), ClaimMayReturn: true,
		ClaimGlobalValues:  map[string]Value{"VALUE": Constant(0)},
		GlobalDeclarations: []proofsource.GlobalDeclaration{{Identity: "global.erh:1", Source: global, SHA256: fmt.Sprintf("%x", digest)}},
	}
	claim := VerifySummaryClaims([]SummaryFunction{old}, nil)["SAFE"]
	var post SummaryPostToken
	for _, candidate := range claim.PostTokens {
		if candidate.CertifiesGlobal("SAFE", "VALUE", Constant(0)) {
			post = candidate
			break
		}
	}
	if !post.Valid() {
		t.Fatal("old post token was not issued")
	}
	witness := RuntimeFactCallWitness{
		Site: CallSiteWitness{Source: "CALL SAFE", Command: "CALL", Target: "SAFE", Authority: authority},
		Fact: "VALUE", Value: Constant(0), Post: post, Revision: post.SourceRevision(), PostKind: RuntimeFactCallPostGlobal,
	}
	if VerifyRuntimeFactCall(witness) {
		t.Fatal("stale post token crossed current authority")
	}
}

func SummaryFunctionCFGForTokenTest() CFGCertificate {
	return CFGCertificate{Nodes: []Node{{Source: "VALUE = 0"}, {Source: "RETURN"}}}
}

func TestRuntimePreservationRejectsConfiguredProfileAndSyntaxMismatch(t *testing.T) {
	token := preservationTokens(t)["safe"]
	profile := RuntimeFactCallPreserveWitness{
		Site: CallSiteWitness{Source: "CALL SAFE", Command: "CALL", Target: "SAFE", Profile: EngineEmueraEM},
		Fact: "VALUE", Token: token, Revision: token.SourceRevision(),
	}
	if VerifyRuntimeFactCallPreservation(profile) {
		t.Fatal("common token crossed configured EM profile")
	}
	syntax := profile
	syntax.Site.Profile = EngineCommon
	syntax.Site.SyntaxPolicy = SyntaxPolicy{CaseSensitive: true, CommandCaseSensitive: true, Configured: true}
	if VerifyRuntimeFactCallPreservation(syntax) {
		t.Fatal("token crossed configured syntax policy")
	}
}

func profileTestToken(t *testing.T, profile EngineProfile) SummaryPreservationToken {
	t.Helper()
	function := preservationSummaryFunction("SAFE", "RETURN")
	function.Profile = profile
	function.CFG.Profile = profile
	claim := VerifySummaryClaims([]SummaryFunction{function}, nil)["SAFE"]
	if !claim.Preservation.Valid() {
		t.Fatalf("profile %v did not issue preservation token", profile)
	}
	return claim.Preservation
}

func TestRuntimeLineageBindsOuterProfileWithoutAuthority(t *testing.T) {
	declarations := []MutationDeclaration{{Name: "VALUE", Source: "#DIM GLOBAL VALUE"}}
	for _, test := range []struct {
		name  string
		outer EngineProfile
		token EngineProfile
	}{
		{name: "common outer rejects EM token", outer: EngineCommon, token: EngineEmueraEM},
		{name: "EM outer rejects common token", outer: EngineEmueraEM, token: EngineCommon},
	} {
		t.Run(test.name, func(t *testing.T) {
			token := profileTestToken(t, test.token)
			witness := RuntimeFactLineageWitness{
				CFG:  CFGCertificate{Profile: test.outer, Nodes: []Node{{Source: "VALUE = 0"}, {Source: "IF SAFE()"}, {Source: "ENDIF"}}},
				Node: 2, Fact: "VALUE", Value: Constant(0),
				Transitions: []RuntimeFactTransition{
					{Node: 0, Witness: RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: "VALUE = 0", Fact: "VALUE", Target: "VALUE", Value: Constant(0), Declarations: declarations}},
					{Node: 1, PreserveStatement: &RuntimeStatementPreservationWitness{Source: "IF SAFE()", Fact: "VALUE", Calls: []RuntimeExpressionCallPreservationWitness{{Target: "SAFE", Token: token, Revision: token.SourceRevision()}}}},
					{Node: 2, PreserveStatement: &RuntimeStatementPreservationWitness{Source: "ENDIF", Fact: "VALUE"}},
				},
			}
			if VerifyRuntimeFactLineage(witness) {
				t.Fatal("embedded call crossed outer profile")
			}
		})
	}
}

func TestRuntimePreservationBindsCurrentMutatingCallee(t *testing.T) {
	global := "#DIM GLOBAL VALUE"
	digest := sha256.Sum256([]byte(global))
	reader := cfgAuthorityReader{paths: []string{"GLOBAL.ERH", "MAIN.ERB"}, files: map[string][]proofsource.Line{
		"GLOBAL.ERH": {{ID: 10, Line: 1, EndLine: 1, Text: global, Active: true}},
		"MAIN.ERB": {
			{ID: 1, Line: 1, EndLine: 1, Text: "@SAFE", Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: "#FUNCTION", Active: true},
			{ID: 3, Line: 3, EndLine: 3, Text: "VALUE = 1", Active: true},
			{ID: 4, Line: 4, EndLine: 4, Text: "RETURNF 0", Active: true},
		},
	}}
	catalog := proofsource.CompileDeclarationSnapshot(reader)
	if catalog == nil {
		t.Fatal("current source catalog missing")
	}
	t.Cleanup(catalog.Release)
	authority := engine.NewCFGAuthority(graph.NewContext(catalog), nil, EngineCommon)
	function, ok := engine.CurrentSourceFunction(authority, "SAFE")
	if !ok {
		t.Fatal("current SAFE definition missing")
	}
	declaration := proofsource.GlobalDeclaration{Identity: "GLOBAL.ERH:1", Source: global, SHA256: fmt.Sprintf("%x", digest)}
	sourceAuthority, ok := catalog.IssueGlobalDeclaration(declaration)
	if !ok {
		t.Fatal("current global declaration missing")
	}
	declaration.SourceAuthority = &sourceAuthority
	function.GlobalDeclarations = []proofsource.GlobalDeclaration{declaration}
	function.ClaimEffects = summaryEffectEngine
	function.ClaimMayReturn = true
	function.ClaimMutations = []MutationTarget{{Kind: MutationGlobalWhole, Name: "VALUE"}}
	function.RequestCapability = true
	claim := VerifySummaryClaims([]SummaryFunction{function}, nil)["SAFE"]
	if !claim.Preservation.Valid() {
		t.Fatal("current mutating source did not issue preservation token")
	}
	if claim.Capability == nil {
		t.Fatal("current mutating source did not issue capability")
	}
	authority = engine.NewCFGAuthority(graph.NewContext(catalog), map[string]SummaryCallCapability{
		"SAFE": {Capability: claim.Capability, Revision: claim.Capability.SourceRevision(), Debug: claim.Capability.Debug()},
	}, EngineCommon)
	witness := RuntimeFactCallPreserveWitness{
		Site:  CallSiteWitness{Source: "CALL SAFE", Command: "CALL", Target: "SAFE", Authority: authority},
		Token: claim.Preservation, Revision: claim.Preservation.SourceRevision(), Fact: "VALUE",
	}
	if VerifyRuntimeFactCallPreservation(witness) {
		t.Fatal("current mutating callee preserved its written global")
	}
	witness.Fact = "LOCAL@SAFE"
	if !VerifyRuntimeFactCallPreservation(witness) {
		t.Fatal("current mutating callee lost a disjoint preservation")
	}
}
