package lineage

import (
	"crypto/sha256"
	"fmt"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type evaluationTestSources map[uint32]string

func (sources evaluationTestSources) LookupEvaluationSource(statement uint32) (string, bool) {
	source, ok := sources[statement]
	return source, ok
}

type summaryApplicationFacts map[string]SummaryCallCapability

func (facts summaryApplicationFacts) LookupSummary(name string) (SummaryCallCapability, bool) {
	bundle, ok := facts[name]
	return bundle, ok
}

func (facts summaryApplicationFacts) LookupSummaryProof(name string) (evidence.SummaryCallProof, bool) {
	bundle, ok := facts[name]
	if !ok {
		return evidence.SummaryCallProof{}, false
	}
	proof := bundle.CallProof()
	return proof, proof.Valid()
}

func applicationCapability(t *testing.T, function SummaryFunction) SummaryCallCapability {
	t.Helper()
	function.RequestCapability = true
	if function.ContextRevision == "" {
		function.ContextRevision = engine.SummaryContextRevision([]engine.SummaryFunction{function}, nil)
	}
	claim := VerifySummaryClaims([]SummaryFunction{function}, nil)[function.Name].Capability
	if claim == nil || !claim.Valid() {
		t.Fatal("fixture capability was not issued")
	}
	return SummaryCallCapability{Capability: claim, Revision: claim.SourceRevision()}
}

func testSummaryCapability(t *testing.T, function SummaryFunction) *SummaryCapability {
	t.Helper()
	function.RequestCapability = true
	capability := VerifySummaryClaims([]SummaryFunction{function}, nil)[function.Name].Capability
	if capability == nil || !capability.Valid() {
		t.Fatalf("missing %s summary capability", function.Name)
	}
	return capability
}

func functionProfile(profiles ...EngineProfile) EngineProfile {
	if len(profiles) != 0 {
		return profiles[0]
	}
	return EngineCommon
}

func testEffectCapability(t *testing.T, name, source string, effects uint64, profiles ...EngineProfile) *SummaryCapability {
	t.Helper()
	function := SummaryFunction{
		Name: name, Header: "@" + name,
		CFG:          CFGCertificate{Nodes: []Node{{Source: source}}, Profile: functionProfile(profiles...)},
		ClaimEffects: effects, ClaimMayReturn: true,
	}
	if len(profiles) != 0 {
		function.Profile = profiles[0]
	}
	return testSummaryCapability(t, function)
}

func preservationSummaryFunction(name, source string) SummaryFunction {
	return SummaryFunction{Name: name, Header: "@" + name, CFG: CFGCertificate{Nodes: []Node{{Source: source}}, Profile: EngineCommon}, ClaimEffects: summaryEffectEngine, ClaimMayReturn: true}
}

func preservationTokens(t *testing.T) map[string]SummaryPreservationToken {
	t.Helper()
	global := "#DIM GLOBAL VALUE"
	digest := sha256.Sum256([]byte(global))
	functions := []SummaryFunction{
		preservationSummaryFunction("SAFE", "RETURN"),
		{Name: "WRITE", Header: "@WRITE", CFG: CFGCertificate{Nodes: []Node{{Source: "VALUE = 1"}, {Source: "RETURN"}}}, ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimMutations: []MutationTarget{{Kind: MutationGlobalWhole, Name: "VALUE"}}, GlobalDeclarations: []proofsource.GlobalDeclaration{{Identity: "global.erh:1", Source: global, SHA256: fmt.Sprintf("%x", digest)}}},
		{Name: "ENGINE", Header: "@ENGINE", CFG: CFGCertificate{Nodes: []Node{{Source: "RESULT = 1"}, {Source: "RETURN"}}}, ClaimMayReturn: true},
		{Name: "CHARACTER", Header: "@CHARACTER", CFG: CFGCertificate{Nodes: []Node{{Source: "CALL CHARLIB"}, {Source: "RETURN"}}}, Calls: map[int][]SummaryCall{0: {{Target: "CHARLIB"}}}, ClaimMayReturn: true},
		{Name: "REF", Header: "@REF(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{true}, Declarations: []string{"#DIM REF ARG"}, CFG: CFGCertificate{Nodes: []Node{{Source: "RETURN"}}}, ClaimEffects: summaryEffectEngine, ClaimMayReturn: true},
		{Name: "REFWRITE", Header: "@REFWRITE(ARG)", Parameters: []string{"ARG"}, RefParameters: []bool{true}, Declarations: []string{"#DIM REF ARG"}, CFG: CFGCertificate{Nodes: []Node{{Source: "ARG = 1"}, {Source: "RETURN"}}}, ClaimEffects: summaryEffectEngine, ClaimMayReturn: true, ClaimMutations: []MutationTarget{{Kind: MutationRefWhole, Parameter: 0}}},
	}
	functions[2].ClaimEffects = summaryEffectEngine
	functions[3].ClaimEffects = summaryEffectEngine | summaryEffectCharacter
	claims := VerifySummaryClaims(functions, map[string]*SummaryCapability{"CHARLIB": testEffectCapability(t, "CHARLIB", "ADDVOIDCHARA", summaryEffectCharacter)})
	tokens := map[string]SummaryPreservationToken{}
	for _, name := range []string{"SAFE", "WRITE", "ENGINE", "CHARACTER", "REF", "REFWRITE"} {
		token := claims[name].Preservation
		if !token.Valid() {
			t.Fatalf("missing %s token", name)
		}
		tokens[strings.ToLower(name)] = token
	}
	return tokens
}
