package engine

import (
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestCFGAuthorityRejectsStaleLocalBatchDependency(t *testing.T) {
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{
		"MAIN.ERB": {
			{ID: 1, Line: 1, EndLine: 1, Text: "@F", Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: "CALL G", Active: true},
			{ID: 3, Line: 3, EndLine: 3, Text: "RETURN", Active: true},
			{ID: 4, Line: 4, EndLine: 4, Text: "@G", Active: true},
			{ID: 5, Line: 5, EndLine: 5, Text: "RETURN", Active: true},
		},
	}}
	catalog := graph.NewContext(proofsource.CompileDeclarations(reader))
	f := testSummaryFunction("MAIN.ERB", reader.files["MAIN.ERB"], "F")
	f.CFG.Nodes = []graph.Node{{Source: "CALL G"}, {Source: "RETURN"}}
	f.Calls = map[int][]SummaryCall{0: {{Target: "G"}}}
	f.RequestCapability = true
	f.ClaimMayReturn = false
	oldG := SummaryFunction{
		Name: "G", DefinitionIdentity: "MAIN.ERB:4", Header: "@G",
		CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "$AGAIN"}, {Source: "GOTO AGAIN"}}},
	}
	verified := VerifySummaryClaims([]SummaryFunction{oldG, f}, nil)["F"]
	if verified.Capability == nil || verified.Fields&SummaryMayReturn == 0 {
		t.Fatalf("non-return capability missing: fields=%b cap=%v", verified.Fields, verified.Capability)
	}
	if verified.Capability.contextCatalog || len(verified.Capability.dependencies) != 0 {
		t.Fatalf("local dependency escaped as external state: catalog=%v deps=%d", verified.Capability.contextCatalog, len(verified.Capability.dependencies))
	}
	authority := NewCFGAuthority(catalog, map[string]SummaryCallCapability{
		"F": {Capability: verified.Capability, Revision: verified.Capability.SourceRevision()},
	})
	if never, known := authority.ResolveNonReturning("F"); known || never {
		t.Fatalf("stale local dependency retained non-return authority: %v/%v", never, known)
	}
}

func TestCFGAuthorityAcceptsUnchangedLocalBatchDependency(t *testing.T) {
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{
		"MAIN.ERB": {
			{ID: 1, Line: 1, EndLine: 1, Text: "@F", Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: "CALL G", Active: true},
			{ID: 3, Line: 3, EndLine: 3, Text: "RETURN", Active: true},
			{ID: 4, Line: 4, EndLine: 4, Text: "@G", Active: true},
			{ID: 5, Line: 5, EndLine: 5, Text: "RETURN", Active: true},
		},
	}}
	catalog := graph.NewContext(proofsource.CompileDeclarations(reader))
	f := testSummaryFunction("MAIN.ERB", reader.files["MAIN.ERB"], "F")
	f.CFG.Nodes = []graph.Node{{Source: "CALL G"}, {Source: "RETURN"}}
	f.Calls = map[int][]SummaryCall{0: {{Target: "G"}}}
	f.RequestCapability = true
	f.ClaimMayReturn = true
	g := testSummaryFunction("MAIN.ERB", reader.files["MAIN.ERB"], "G")
	g.CFG.Nodes = []graph.Node{{Source: "RETURN"}}
	verified := VerifySummaryClaims([]SummaryFunction{g, f}, nil)["F"]
	if verified.Capability == nil {
		t.Fatal("unchanged local dependency did not issue a capability")
	}
	authority := NewCFGAuthority(catalog, map[string]SummaryCallCapability{
		"F": {Capability: verified.Capability, Revision: verified.Capability.SourceRevision()},
	})
	if never, known := authority.ResolveNonReturning("F"); !known || never {
		t.Fatalf("unchanged local dependency was not accepted: %v/%v", never, known)
	}
}

func TestSummaryBatchDependencyCycleDoesNotCachePartialSuccess(t *testing.T) {
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{
		"MAIN.ERB": {
			{ID: 1, Line: 1, EndLine: 1, Text: "@A", Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: "CALL B", Active: true},
			{ID: 3, Line: 3, EndLine: 3, Text: "CALL H", Active: true},
			{ID: 4, Line: 4, EndLine: 4, Text: "RETURN", Active: true},
			{ID: 5, Line: 5, EndLine: 5, Text: "@B", Active: true},
			{ID: 6, Line: 6, EndLine: 6, Text: "CALL A", Active: true},
			{ID: 7, Line: 7, EndLine: 7, Text: "RETURN", Active: true},
			{ID: 8, Line: 8, EndLine: 8, Text: "@H", Active: true},
			{ID: 9, Line: 9, EndLine: 9, Text: "RETURN", Active: true},
		},
	}}
	catalog := graph.NewContext(proofsource.CompileDeclarations(reader))
	identity, lines := "MAIN.ERB", reader.files["MAIN.ERB"]
	a := testSummaryFunction(identity, lines, "A")
	b := testSummaryFunction(identity, lines, "B")
	oldH := testSummaryFunction("MAIN.ERB", []proofsource.Line{
		{ID: 8, Line: 8, EndLine: 8, Text: "@H", Active: true},
		{ID: 10, Line: 9, EndLine: 9, Text: "$LOOP", Active: true},
		{ID: 11, Line: 10, EndLine: 10, Text: "GOTO LOOP", Active: true},
	}, "H")
	functions := map[string]SummaryFunction{"A": a, "B": b, "H": oldH}
	programs := map[string]summaryProgram{
		"A": {calls: map[int][]SummaryCall{0: {{Target: "B"}}, 1: {{Target: "H"}}}},
		"B": {calls: map[int][]SummaryCall{0: {{Target: "A"}}}},
	}
	snapshot := buildSummaryBatchDependencySnapshot(functions, programs, func(name string) string { return name })
	checked := make(map[summaryBatchDependencyKey]uint8)
	if summaryBatchDependenciesMatchCatalog(&SummaryCapability{batchDependencies: snapshot, batchRoot: "A"}, catalog, catalog.NamePolicy(), value.EngineCommon, checked) {
		t.Fatal("stale outgoing dependency was accepted")
	}
	if summaryBatchDependenciesMatchCatalog(&SummaryCapability{batchDependencies: snapshot, batchRoot: "B"}, catalog, catalog.NamePolicy(), value.EngineCommon, checked) {
		t.Fatal("cycle member reused partial success after failed root")
	}
}

func TestSummaryBatchDependencyChecksTransitiveCallee(t *testing.T) {
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{
		"MAIN.ERB": {
			{ID: 1, Line: 1, EndLine: 1, Text: "@A", Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: "CALL B", Active: true},
			{ID: 3, Line: 3, EndLine: 3, Text: "RETURN", Active: true},
			{ID: 4, Line: 4, EndLine: 4, Text: "@B", Active: true},
			{ID: 5, Line: 5, EndLine: 5, Text: "CALL H", Active: true},
			{ID: 6, Line: 6, EndLine: 6, Text: "RETURN", Active: true},
			{ID: 7, Line: 7, EndLine: 7, Text: "@H", Active: true},
			{ID: 8, Line: 8, EndLine: 8, Text: "RETURN", Active: true},
		},
	}}
	catalog := graph.NewContext(proofsource.CompileDeclarations(reader))
	identity, lines := "MAIN.ERB", reader.files["MAIN.ERB"]
	a := testSummaryFunction(identity, lines, "A")
	b := testSummaryFunction(identity, lines, "B")
	oldH := testSummaryFunction("MAIN.ERB", []proofsource.Line{
		{ID: 7, Line: 7, EndLine: 7, Text: "@H", Active: true},
		{ID: 10, Line: 8, EndLine: 8, Text: "$LOOP", Active: true},
		{ID: 11, Line: 9, EndLine: 9, Text: "GOTO LOOP", Active: true},
	}, "H")
	functions := map[string]SummaryFunction{"A": a, "B": b, "H": oldH}
	programs := map[string]summaryProgram{
		"A": {calls: map[int][]SummaryCall{0: {{Target: "B"}}}},
		"B": {calls: map[int][]SummaryCall{0: {{Target: "H"}}}},
	}
	snapshot := buildSummaryBatchDependencySnapshot(functions, programs, func(name string) string { return name })
	if summaryBatchDependenciesMatchCatalog(&SummaryCapability{batchDependencies: snapshot, batchRoot: "A"}, catalog, catalog.NamePolicy(), value.EngineCommon, make(map[summaryBatchDependencyKey]uint8)) {
		t.Fatal("transitive stale dependency was accepted")
	}
}

func TestSealedBatchProofTracksCatalogCycle(t *testing.T) {
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{
		"MAIN.ERB": {
			{ID: 1, Line: 1, EndLine: 1, Text: "@A", Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: "CALL B", Active: true},
			{ID: 3, Line: 3, EndLine: 3, Text: "RETURN", Active: true},
			{ID: 4, Line: 4, EndLine: 4, Text: "@B", Active: true},
			{ID: 5, Line: 5, EndLine: 5, Text: "CALL A", Active: true},
			{ID: 6, Line: 6, EndLine: 6, Text: "RETURN", Active: true},
		},
	}}
	identity, lines := "MAIN.ERB", reader.files["MAIN.ERB"]
	a := testSummaryFunction(identity, lines, "A")
	b := testSummaryFunction(identity, lines, "B")
	a.CFG.Nodes = []graph.Node{{Source: "CALL B"}, {Source: "RETURN"}}
	b.CFG.Nodes = []graph.Node{{Source: "CALL A"}, {Source: "RETURN"}}
	a.Calls = map[int][]SummaryCall{0: {{Target: "B"}}}
	b.Calls = map[int][]SummaryCall{0: {{Target: "A"}}}
	a.RequestCapability, b.RequestCapability = true, true
	verified := VerifySummaryClaims([]SummaryFunction{a, b}, nil)
	calls := make(map[string]SummaryCallCapability)
	for _, name := range []string{"A", "B"} {
		capability := verified[name].Capability
		if capability == nil || !capability.Valid() || !capability.CallProof().Valid() {
			t.Fatalf("missing sealed proof for %s", name)
		}
		proof := capability.CallProof()
		dependencies := proof.BatchDependencies()
		if proof.BatchRoot() != name || proof.BatchFingerprint() == "" || len(dependencies) != 2 || dependencies[0].Name != "A" || dependencies[1].Name != "B" || len(dependencies[0].Calls) != 1 || len(dependencies[1].Calls) != 1 || dependencies[0].Calls[0] != "B" || dependencies[1].Calls[0] != "A" {
			t.Fatalf("incomplete batch proof for %s: %#v", name, dependencies)
		}
		calls[name] = SummaryCallCapability{Capability: capability, Revision: capability.SourceRevision()}
	}
	catalog := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	defer catalog.Release()
	authority := NewCFGAuthority(catalog, calls)
	for _, name := range []string{"A", "B"} {
		if never, known := authority.ResolveNonReturning(name); !known || !never {
			t.Fatalf("unchanged cycle rejected for %s: %v/%v", name, never, known)
		}
	}
	reader.files["MAIN.ERB"][4].Text = "RETURN"
	changed := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	defer changed.Release()
	authority = NewCFGAuthority(changed, calls)
	for _, name := range []string{"A", "B"} {
		if never, known := authority.ResolveNonReturning(name); known || never {
			t.Fatalf("stale cycle accepted for %s: %v/%v", name, never, known)
		}
	}
}
