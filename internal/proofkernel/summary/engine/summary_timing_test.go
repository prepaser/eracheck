package engine

import (
	"reflect"
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	source "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestSummaryTimingPreservesVerification(t *testing.T) {
	functions := []SummaryFunction{{Name: "F", Header: "@F(ARG)", Parameters: []string{"ARG"},
		RefParameters: []bool{false}, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF ARG + 1"}}},
		ClaimExpression: "ARG + 1", ClaimDependencies: []uint64{1}, ClaimPure: true, ClaimMayReturn: true,
		RequestCapability: true,
	}}
	want := VerifySummaryClaims(functions, nil)
	var timing SummaryTimings
	got := VerifySummaryClaimsMeasured(functions, nil, &timing)
	if !reflect.DeepEqual(got, want) {
		t.Fatal("timing changed certification")
	}
	if timing.Compile < timing.CapabilityImport || timing.Solve <= 0 || timing.Certify <= 0 {
		t.Fatalf("invalid phase accounting: %+v", timing)
	}
}

func TestSummaryVerificationReusesComputedRevisions(t *testing.T) {
	functions := []SummaryFunction{{Name: "F", DefinitionIdentity: "game.erb:1", Header: "@F(ARG)",
		Parameters: []string{"arg"}, RefParameters: []bool{false},
		CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF ARG + 1"}}},
		ClaimExpression: "ARG + 1", ClaimDependencies: []uint64{1}, ClaimPure: true, ClaimMayReturn: true,
		RequestCapability: true,
	}}
	reference := append([]SummaryFunction(nil), functions...)
	contextRevision := SummaryContextRevision(reference, nil)
	want := make(map[string]source.Revision, len(reference))
	for index := range reference {
		reference[index].ContextRevision = contextRevision
		want[reference[index].Name] = SummaryFunctionRevision(reference[index])
	}

	gotClaims, gotRevisions, reusable := VerifySummaryClaimsWithRevisionsMeasured(functions, nil, nil)
	if !reusable {
		t.Fatal("stable normalized metadata did not permit revision reuse")
	}
	if !reflect.DeepEqual(gotRevisions, want) {
		t.Fatalf("reused revisions = %#v, computed revisions = %#v", gotRevisions, want)
	}
	claim := gotClaims["F"]
	if claim.Capability == nil {
		t.Fatal("revision fixture did not issue a capability")
	}
	if claim.Capability.SourceRevision() != gotRevisions["F"] {
		t.Fatal("capability did not reuse the batch source revision")
	}
	if !claim.Capability.ValidForRevision(gotRevisions["F"]) {
		t.Fatal("stable publication revision no longer authorizes its capability")
	}
	if claim.Preservation.Valid() && claim.Preservation.SourceRevision() != gotRevisions["F"] {
		t.Fatal("preservation token did not reuse the batch source revision")
	}
	for _, token := range claim.PostTokens {
		if token.SourceRevision() != gotRevisions["F"] {
			t.Fatal("post token did not reuse the batch source revision")
		}
	}
}

func TestSummaryRevisionBatchPreservesPublicationRevisionWhenCompileTrimsSource(t *testing.T) {
	nodes := make([]graph.Node, 1, 2)
	nodes[0] = graph.Node{Source: "  RETURNF 1  "}
	function := SummaryFunction{
		Name: "TRIMMED", DefinitionIdentity: "game.erb:1", Header: "@TRIMMED",
		RequestCapability: true, CFG: graph.CFGCertificate{Nodes: nodes},
		ClaimExpression: "1", ClaimMayReturn: true, ClaimReturn: Constant(1), ClaimPure: true,
	}
	functions := []SummaryFunction{function}
	contextRevision := SummaryContextRevision(functions, nil)
	publicationFunction := function
	publicationFunction.ContextRevision = contextRevision
	publicationRevision := SummaryFunctionRevision(publicationFunction)
	authenticatedFunction := function
	authenticatedFunction.ContextRevision = contextRevision
	authenticatedFunction.CFG.Nodes = []graph.Node{{Source: "RETURNF 1"}}
	authenticatedRevision := SummaryFunctionRevision(authenticatedFunction)

	claims, publicationRevisions, reusable := VerifySummaryClaimsWithRevisionsMeasured(functions, nil, nil)
	if reusable {
		t.Fatal("whitespace-mutated CFG source reused the compiled revision for publication")
	}
	if publicationRevisions[function.Name] != publicationRevision {
		t.Fatalf("publication revision = %#v, want pre-compile %#v", publicationRevisions[function.Name], publicationRevision)
	}
	if functions[0].CFG.Nodes[0].Source != "  RETURNF 1  " {
		t.Fatal("summary verification mutated caller CFG source")
	}
	capability := claims[function.Name].Capability
	if capability == nil || capability.SourceRevision() != authenticatedRevision {
		t.Fatalf("capability revision = %#v, want authenticated %#v", capability, authenticatedRevision)
	}
	if capability.SourceRevision() == publicationRevisions[function.Name] {
		t.Fatal("fixture did not distinguish kernel authentication from publication identity")
	}
	if capability.ValidForRevision(publicationRevisions[function.Name]) {
		t.Fatal("source normalization promoted a previously rejected capability")
	}
}

func TestSummaryRevisionBatchRejectsAmbiguousNames(t *testing.T) {
	functions := []SummaryFunction{
		{Name: "DUP", DefinitionIdentity: "a.erb:1", Header: "@DUP", RequestCapability: true,
			CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF 1"}}},
			ClaimExpression: "1", ClaimMayReturn: true, ClaimReturn: Constant(1), ClaimPure: true},
		{Name: "DUP", DefinitionIdentity: "b.erb:1", Header: "@DUP", RequestCapability: true,
			CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURNF 2"}}},
			ClaimExpression: "2", ClaimMayReturn: true, ClaimReturn: Constant(2), ClaimPure: true},
	}
	reference := append([]SummaryFunction(nil), functions...)
	contextRevision := SummaryContextRevision(reference, nil)
	for index := range reference {
		reference[index].ContextRevision = contextRevision
	}
	wantLastRevision := SummaryFunctionRevision(reference[len(reference)-1])
	claims, revisions, reusable := VerifySummaryClaimsWithRevisionsMeasured(functions, nil, nil)
	if reusable {
		t.Fatal("duplicate names made the batch revision map ambiguous")
	}
	if _, ok := revisions["DUP"]; ok {
		t.Fatal("ambiguous function name received a reusable revision")
	}
	claim := claims["DUP"]
	if claim.Capability == nil || claim.Capability.SourceRevision() != wantLastRevision {
		t.Fatalf("duplicate-name capability revision = %#v, want %#v", claim.Capability, wantLastRevision)
	}
	if claim.Preservation.Valid() && claim.Preservation.SourceRevision() != wantLastRevision {
		t.Fatal("duplicate-name preservation token changed its source identity")
	}
}

func TestSummaryRevisionBatchRejectsCaseFoldedDuplicates(t *testing.T) {
	functions := []SummaryFunction{
		{Name: "F", Header: "@F", CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURN"}}}},
		{Name: "f", Header: "@f", CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURN"}}}},
	}
	_, revisions, reusable := VerifySummaryClaimsWithRevisionsMeasured(functions, nil, nil)
	if reusable || len(revisions) != 0 {
		t.Fatalf("case-folded duplicate revisions = %#v, reusable=%v", revisions, reusable)
	}
}
