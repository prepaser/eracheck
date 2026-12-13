package engine

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	"strings"
	"testing"

	mutation "github.com/prepaser/eracheck/internal/proofkernel/mutation"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestSummaryCapabilityBindsCurrentDefinitionRevision(t *testing.T) {
	function := preservationSummaryFunction("SAFE", "RETURN")
	function.RequestCapability = true
	claim := VerifySummaryClaims([]SummaryFunction{function}, nil)["SAFE"]
	if claim.Capability == nil || !claim.Capability.ValidFor(function) {
		t.Fatalf("capability does not authenticate current definition: %#v", claim.Capability)
	}
	changed := function
	changed.CFG = graph.CFGCertificate{Nodes: []graph.Node{{Source: "RESULT = 1"}, {Source: "RETURN"}}}
	if claim.Capability.ValidFor(changed) {
		t.Fatal("capability authenticated a stale definition")
	}
	if claim.Capability.ValidForRevision(SummaryFunctionRevision(changed)) {
		t.Fatal("capability authenticated a mismatched revision")
	}
	identityChanged := function
	identityChanged.DefinitionIdentity = "other.erb:7"
	if claim.Capability.ValidFor(identityChanged) {
		t.Fatal("capability authenticated a different definition identity")
	}
	nameChanged := function
	nameChanged.Name = "OTHER"
	nameChanged.Header = "@OTHER"
	if claim.Capability.ValidFor(nameChanged) {
		t.Fatal("capability authenticated a different function name")
	}
	evidenceChanged := function
	evidenceChanged.GlobalDeclarations = []proofsource.GlobalDeclaration{{Identity: "globals.erh:1", Source: "#DIM GLOBAL OTHER", SHA256: "evidence"}}
	if claim.Capability.ValidFor(evidenceChanged) {
		t.Fatal("capability authenticated changed global declaration evidence")
	}
}

func TestSummaryRevisionBindsSourceDeclarationRequirement(t *testing.T) {
	function := preservationSummaryFunction("SAFE", "RETURN")
	function.RequestCapability = true
	claim := VerifySummaryClaims([]SummaryFunction{function}, nil)["SAFE"]
	if claim.Capability == nil {
		t.Fatal("missing baseline capability")
	}
	changed := function
	changed.RequireSourceDeclarations = true
	if SummaryFunctionRevision(changed) == SummaryFunctionRevision(function) || claim.Capability.ValidFor(changed) {
		t.Fatal("source declaration requirement was omitted from capability identity")
	}
}

func TestSummaryCapabilityRevisionChangesWhenImportedCalleeChanges(t *testing.T) {
	callee := testEffectCapability(t, "CALLEE", "RETURN", 0)
	caller := SummaryFunction{
		Name: "CALLER", Header: "@CALLER", RequestCapability: true,
		CFG:   graph.CFGCertificate{Nodes: []graph.Node{{Source: "CALL CALLEE"}, {Source: "RETURN"}}},
		Calls: map[int][]SummaryCall{0: {{Target: "CALLEE"}}}, ClaimMayReturn: true,
	}
	first := VerifySummaryClaims([]SummaryFunction{caller}, map[string]*SummaryCapability{"CALLEE": callee})["CALLER"]
	if first.Capability == nil || !first.Capability.Valid() {
		t.Fatalf("missing caller capability: %#v", first)
	}
	changedCallee := testEffectCapability(t, "CALLEE", "RESULT = 1", summaryEffectEngine)
	second := VerifySummaryClaims([]SummaryFunction{caller}, map[string]*SummaryCapability{"CALLEE": changedCallee})["CALLER"]
	if second.Capability == nil || first.Capability.SourceRevision() == second.Capability.SourceRevision() {
		t.Fatal("caller capability revision did not include imported callee revision")
	}
}

func TestSummaryCapabilityRevisionChangesWhenSameComponentMemberChanges(t *testing.T) {
	callee := preservationSummaryFunction("CALLEE", "RETURN")
	callee.RequestCapability = true
	caller := preservationSummaryFunction("CALLER", "RETURN")
	caller.RequestCapability = true
	first := VerifySummaryClaims([]SummaryFunction{caller, callee}, nil)["CALLER"]
	if first.Capability == nil || !first.Capability.Valid() {
		t.Fatalf("missing same-component caller capability: %#v", first)
	}
	changedCallee := callee
	changedCallee.CFG = graph.CFGCertificate{Nodes: []graph.Node{{Source: "RESULT = 1"}, {Source: "RETURN"}}}
	second := VerifySummaryClaims([]SummaryFunction{caller, changedCallee}, nil)["CALLER"]
	if second.Capability == nil || first.Capability.SourceRevision() == second.Capability.SourceRevision() {
		t.Fatal("same-component callee change did not invalidate caller revision")
	}
}

func TestSummaryPreservationAndPostTokensBindCurrentDefinition(t *testing.T) {
	function := preservationSummaryFunction("SAFE", "RETURN")
	function.RequestCapability = true
	claim := VerifySummaryClaims([]SummaryFunction{function}, nil)["SAFE"]
	if !claim.Preservation.ValidFor(function) {
		t.Fatalf("preservation token does not authenticate current definition: %#v", claim.Preservation)
	}
	if !claim.Preservation.ValidForRevision(SummaryFunctionRevision(function)) {
		t.Fatal("preservation token rejected its current revision")
	}
	changed := function
	changed.CFG = graph.CFGCertificate{Nodes: []graph.Node{{Source: "RESULT = 1"}, {Source: "RETURN"}}}
	if claim.Preservation.ValidFor(changed) {
		t.Fatal("preservation token authenticated a stale definition")
	}
	if claim.Preservation.ValidForRevision(SummaryFunctionRevision(changed)) {
		t.Fatal("preservation token accepted a mismatched call revision")
	}

	postFunction := SummaryFunction{
		Name: "SET", Header: "@SET(ARG)", Parameters: []string{"ARG"},
		RefParameters: []bool{true}, Declarations: []string{summaryRefArg},
		CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: "ARG = 2"}, {Source: "RETURN"}}},
		ClaimMayReturn: true, ClaimEffects: 0, ClaimUnknown: 0, ClaimWrites: 0,
		ClaimRefValues: map[int]value2.Value{0: Constant(2)},
	}
	postClaim := VerifySummaryClaims([]SummaryFunction{postFunction}, nil)["SET"]
	if len(postClaim.PostTokens) == 0 || !postClaim.PostTokens[0].ValidFor(postFunction) {
		t.Fatalf("post token does not authenticate current definition: %#v", postClaim.PostTokens)
	}
	if postClaim.PostTokens[0].ValidFor(changed) {
		t.Fatal("post token authenticated a mismatched definition")
	}
	post := postClaim.PostTokens[0]
	if !post.Valid() || !post.ValidForRevision(SummaryFunctionRevision(postFunction)) ||
		post.ValidForRevision(SummaryFunctionRevision(changed)) || !claim.Preservation.Valid() {
		t.Fatal("token revision API disagrees with definition authentication")
	}
}

func TestSummaryRevisionRejectsMalformedDigest(t *testing.T) {
	for _, revision := range []proofsource.Revision{{}, {Identity: "F"}, {Identity: "F", SHA256: strings.Repeat("z", 64)}} {
		if revision.Valid() || revision.Matches(revision) {
			t.Fatal("invalid revision accepted")
		}
	}
	r := SummaryFunctionRevision(preservationSummaryFunction("F", "RETURN"))
	if !r.Matches(r) || r.Matches(proofsource.Revision{Identity: "G", SHA256: r.SHA256}) {
		t.Fatal("revision identity mismatch")
	}
}

func TestAbsentSummaryCapabilityExposesNoAuthority(t *testing.T) {
	var capability *SummaryCapability
	if capability.Valid() || capability.SourceRevision().Valid() || capability.SummaryExpression() != "" ||
		capability.CertifiesFormalDependency(-1) || capability.CertifiesFormalDependency(1000) ||
		capability.CertifiesGlobalDependency("G") || capability.CertifiesGlobalElementDependency("$ARRAY:G:1") {
		t.Fatal("absent capability exposed authority")
	}
	if facts, ok := SummaryCallDependencies("IF F(G)", capability, proofsource.Revision{}); ok || facts != nil {
		t.Fatal("missing call capability accepted")
	}
}

func TestSummaryRevisionBindsOnlyObservedAvailability(t *testing.T) {
	f := preservationSummaryFunction("F", "TRYCCALL G")
	f.CFG.Nodes = append(f.CFG.Nodes, graph.Node{Source: "CATCH"}, graph.Node{Source: "ENDCATCH"})
	f.CFG.Available = map[string]bool{"G": true, "UNRELATED": true}
	original := SummaryFunctionRevision(f)
	f.CFG.Available["UNRELATED"] = false
	if SummaryFunctionRevision(f) != original {
		t.Fatal("unobserved availability affected revision")
	}
	f.CFG.Available["G"] = false
	unavailable := SummaryFunctionRevision(f)
	if unavailable == original {
		t.Fatal("observed availability was not bound")
	}
	delete(f.CFG.Available, "G")
	if SummaryFunctionRevision(f) == unavailable {
		t.Fatal("undeclared and ambiguous targets conflated")
	}
}

func TestCapabilityStateOwnsDependencySlices(t *testing.T) {
	in := summaryState{summaryParameterMetadata: summaryParameterMetadata{parameters: []string{"ARG"}, refParameters: []bool{false}}, dependencies: []uint64{1},
		globalDependencies: []string{"G"}, globalElementDependencies: []string{"$ARRAY:G:1"},
		mutations: []mutation.MutationTarget{{Kind: mutation.MutationGlobalWhole, Name: "G"}}}
	out := certifiedExternalState(in, SummaryVerification{Fields: SummaryDependencies | SummaryMutationFootprint})
	in.parameters[0], in.refParameters[0], in.dependencies[0] = "FORGED", true, 0
	in.globalDependencies[0], in.globalElementDependencies[0], in.mutations[0].Name = "H", "$ARRAY:H:1", "H"
	if out.parameters[0] != "ARG" || out.refParameters[0] || out.dependencies[0] != 1 ||
		out.globalDependencies[0] != "G" || out.globalElementDependencies[0] != "$ARRAY:G:1" || out.mutations[0].Name != "G" {
		t.Fatal("capability borrowed mutable solver storage")
	}
}

func TestSummaryTokenMutationInvalidatesAuthentication(t *testing.T) {
	function := preservationSummaryFunction("SAFE", "RETURN")
	function.RequestCapability = true
	claim := VerifySummaryClaims([]SummaryFunction{function}, nil)["SAFE"]
	token := claim.Preservation
	token.identity = "other.erb:1"
	if token.valid() {
		t.Fatal("mutated preservation token remained valid")
	}
	postFunction := SummaryFunction{
		Name: "SET", Header: "@SET(ARG)", Parameters: []string{"ARG"},
		RefParameters: []bool{true}, Declarations: []string{summaryRefArg},
		CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: "ARG = 2"}, {Source: "RETURN"}}},
		ClaimMayReturn: true, ClaimEffects: 0, ClaimUnknown: 0, ClaimWrites: 0,
		ClaimRefValues: map[int]value2.Value{0: Constant(2)},
	}
	postClaim := VerifySummaryClaims([]SummaryFunction{postFunction}, nil)["SET"]
	if len(postClaim.PostTokens) == 0 {
		t.Fatal("missing post token")
	}
	post := postClaim.PostTokens[0]
	post.value = Constant(99)
	if post.valid() || post.CertifiesRef("SET", 0, Constant(2)) {
		t.Fatal("mutated post token remained valid")
	}
}

func TestSummaryCapabilitySealCoversFieldsExpressionAndState(t *testing.T) {
	function := preservationSummaryFunction("SAFE", "RETURN")
	function.RequestCapability = true
	claim := VerifySummaryClaims([]SummaryFunction{function}, nil)["SAFE"]
	if claim.Capability == nil || !claim.Capability.Valid() {
		t.Fatal("missing capability")
	}
	mutations := []func(*SummaryCapability){
		func(capability *SummaryCapability) { capability.fields ^= SummaryPurity },
		func(capability *SummaryCapability) { capability.expression = "FORGED" },
		func(capability *SummaryCapability) { capability.state.returnValue = Constant(9) },
		func(capability *SummaryCapability) { capability.state.dependencies = []uint64{1} },
		func(capability *SummaryCapability) { capability.state.pure = !capability.state.pure },
	}
	for index, mutate := range mutations {
		candidate := *claim.Capability
		mutate(&candidate)
		if candidate.Valid() {
			t.Errorf("mutation %d retained capability validity", index)
		}
	}
}
