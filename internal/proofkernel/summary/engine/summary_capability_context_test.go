package engine

import (
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"testing"

	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestSummaryCapabilitySealCoversAllCertifiedPostState(t *testing.T) {
	capability := testEffectCapability(t, "F", "RETURN", 0)
	mutations := []func(*SummaryCapability){
		func(c *SummaryCapability) { c.state.refValues = map[int]value.Value{0: Constant(1)} },
		func(c *SummaryCapability) { c.state.refKnown = map[int]bool{0: true} },
		func(c *SummaryCapability) {
			c.state.refElements = map[int]map[string]value.Value{0: {":1": Constant(1)}}
		},
		func(c *SummaryCapability) { c.state.refElementKnown = map[int]map[string]bool{0: {":1": true}} },
		func(c *SummaryCapability) { c.state.globalValues = map[string]value.Value{"G": Constant(1)} },
		func(c *SummaryCapability) { c.state.globalKnown = map[string]bool{"G": true} },
		func(c *SummaryCapability) { c.state.characterCount = Constant(1) },
		func(c *SummaryCapability) { c.state.characterCountKnown = true },
		func(c *SummaryCapability) { c.state.characterCountCertified = true },
		func(c *SummaryCapability) { c.state.resources = map[string]value.Value{"R": Constant(1)} },
		func(c *SummaryCapability) { c.state.resourcesKnown = map[string]bool{"R": true} },
		func(c *SummaryCapability) { c.state.resourcesCertified = map[string]bool{"R": true} },
	}
	for index, mutate := range mutations {
		candidate := *capability
		mutate(&candidate)
		if candidate.Valid() {
			t.Errorf("post-state mutation %d retained capability validity", index)
		}
	}
}

func TestSummaryCapabilityRevisionBindsSourceContext(t *testing.T) {
	reader := declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{{
		{ID: 1, Line: 1, Text: "@F", Active: true},
	}}}
	catalog := graph.NewContext(proofsource.CompileDeclarations(reader))
	function := SummaryFunction{
		Name: "F", Header: "@F", Context: catalog, RequestCapability: true,
		CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURN"}}}, ClaimMayReturn: true,
	}
	capability := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"].Capability
	if capability == nil || !capability.ValidFor(function) {
		t.Fatal("source catalog was not bound to capability revision")
	}
	changed := function
	changed.Context = graph.NewContext(proofsource.CompileDeclarations(reader))
	if changed.Context.SourceCatalog().Digest() != catalog.SourceCatalog().Digest() || !capability.ValidFor(changed) {
		t.Fatal("equivalent source snapshot was rejected")
	}
	changedReader := declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{{{ID: 1, Line: 1, Text: "@OTHER", Active: true}}}}
	changed.Context = graph.NewContext(proofsource.CompileDeclarations(changedReader))
	if capability.ValidFor(changed) {
		t.Fatal("changed source catalog retained capability validity")
	}
	catalog.Release()
	if capability.ValidFor(function) {
		t.Fatal("released source catalog retained capability validity")
	}
}

func TestSummaryCapabilityUsesDefinitionIdentityForMixedNamePolicy(t *testing.T) {
	policy := policy2.NamePolicy{Variables: policy2.NameMatchFold, Functions: policy2.NameMatchExact, Labels: policy2.NameMatchFold, Configured: true}
	reader := declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{{
		{ID: 1, Line: 1, EndLine: 1, Text: "@foo", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#FUNCTION", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "RETURN", Active: true},
	}}}
	catalog := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader, policy))
	if catalog == nil {
		t.Fatal("source snapshot was not compiled")
	}
	defer catalog.Release()
	shadow, ok := catalog.SourceCatalog().IssueFunctionShadowAuthority()
	if !ok || !shadow.Shadows("FOO", policy) || shadow.Shadows("foo", policy) {
		t.Fatalf("definition shadow identity = %#v", shadow.Names())
	}
	function := SummaryFunction{
		Name: "foo", Header: "@foo", NamePolicy: policy, SyntaxPolicy: defaultSyntaxPolicy(), Profile: value.EngineEmueraEM,
		Context: catalog, CFG: graph.CFGCertificate{NamePolicy: policy, SyntaxPolicy: defaultSyntaxPolicy(), Profile: value.EngineEmueraEM, Nodes: []graph.Node{{Source: "RETURN"}}},
		ClaimMayReturn: true, RequestCapability: true,
	}
	result := VerifySummaryClaims([]SummaryFunction{function}, nil)["foo"]
	if result.Capability == nil || result.Capability.name != "FOO" {
		t.Fatalf("capability definition identity = %#v", result.Capability)
	}
	if SummaryFunctionRevision(function).Identity != "function:FOO" {
		t.Fatalf("revision identity = %q", SummaryFunctionRevision(function).Identity)
	}
	if !result.Capability.MatchesName("FOO") || result.Capability.MatchesName("foo") {
		t.Fatal("capability accepted the wrong function reference spelling")
	}

	folded := function
	folded.NamePolicy = policy2.NamePolicy{Variables: policy2.NameMatchFold, Functions: policy2.NameMatchFold, Labels: policy2.NameMatchFold, Configured: true}
	folded.CFG.NamePolicy = folded.NamePolicy
	folded.Context = graph.NewContext(proofsource.CompileDeclarationSnapshot(reader, folded.NamePolicy))
	defer folded.Context.Release()
	foldedResult := VerifySummaryClaims([]SummaryFunction{folded}, nil)["FOO"]
	if foldedResult.Capability == nil || foldedResult.Capability.name != "FOO" || !foldedResult.Capability.MatchesName("foo") {
		t.Fatalf("folded definition/reference control = %#v", foldedResult.Capability)
	}
}

func TestSummaryCapabilitySnapshotRejectsChangedSource(t *testing.T) {
	reader := declarationCatalogReader{paths: []string{"MAIN.ERB"}, files: [][]proofsource.Line{{
		{ID: 1, Line: 1, Text: "@F", Active: true},
	}}}
	catalog := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	function := SummaryFunction{
		Name: "F", Header: "@F", Context: catalog, RequestCapability: true,
		CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURN"}}}, ClaimMayReturn: true,
	}
	capability := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"].Capability
	if capability == nil || !capability.ValidFor(function) {
		t.Fatal("source snapshot was not bound to capability revision")
	}
	reader.files[0][0].Text = "@OTHER"
	if !capability.ValidFor(function) {
		t.Fatal("external reader mutation changed a sealed source snapshot")
	}
	changed := function
	changed.Context = graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	if capability.ValidFor(changed) {
		t.Fatal("changed source snapshot retained the old capability")
	}
}

func TestSummaryCapabilityRevisionBindsSourceAuthority(t *testing.T) {
	reader := declarationCatalogReader{paths: []string{"GLOBAL.ERH"}, files: [][]proofsource.Line{{
		{ID: 1, Line: 1, Text: "#DIM GLOBAL_VALUE", Active: true},
	}}}
	catalog := graph.NewContext(proofsource.CompileDeclarations(reader))
	declaration := proofsource.GlobalDeclaration{Identity: "GLOBAL.ERH:1", Source: "#DIM GLOBAL_VALUE", SHA256: proofsource.TextDigest("#DIM GLOBAL_VALUE")}
	authority, ok := catalog.SourceCatalog().IssueGlobalDeclaration(declaration)
	if !ok {
		t.Fatal("source authority was not issued")
	}
	declaration.SourceAuthority = &authority
	function := SummaryFunction{
		Name: "F", Header: "@F", Context: catalog, RequireSourceDeclarations: true,
		GlobalDeclarations: []proofsource.GlobalDeclaration{declaration}, RequestCapability: true,
		CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "RETURN"}}}, ClaimMayReturn: true,
	}
	capability := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"].Capability
	if capability == nil || !capability.ValidFor(function) {
		t.Fatal("source authority was not bound to capability revision")
	}
	changed := function
	changed.GlobalDeclarations = append([]proofsource.GlobalDeclaration(nil), function.GlobalDeclarations...)
	changed.GlobalDeclarations[0].SourceAuthority = nil
	if capability.ValidFor(changed) {
		t.Fatal("removed source authority retained capability validity")
	}
}

func TestCFGAuthoritySyntaxBinding(t *testing.T) {
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{
		"MAIN.ERB": {{ID: 1, Line: 1, Text: "@F", Active: true}},
	}}
	strict := policy2.SyntaxPolicy{Configured: true, CommandCaseSensitive: true}
	authority := NewCFGAuthorityWithSyntax(graph.NewContext(proofsource.CompileDeclarations(reader)), nil, strict)
	if available, known := authority.ResolveFor(defaultNamePolicy(), "F"); known || available {
		t.Fatal("syntax-mismatched authority resolved a function")
	}
	if available, known := authority.ResolveFor(defaultNamePolicy(), "F", strict); !known || !available {
		t.Fatal("syntax-matched authority did not resolve a function")
	}
}

func TestSummaryCapabilityValidForSourceBindsPresentContextAndCFGIdentity(t *testing.T) {
	function := SummaryFunction{
		Name: "F", Header: "@F", RequestCapability: true, ClaimMayReturn: true,
		CFG: graph.CFGCertificate{FunctionIdentity: "MAIN.ERB:1:@F", Nodes: []graph.Node{{Source: "RETURN"}}},
	}
	result := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
	if result.Capability == nil || !result.Capability.Valid() {
		t.Fatalf("capability was not issued: %#v", result)
	}

	bound := function
	bound.ContextRevision = result.Capability.ContextRevision()
	if !result.Capability.ValidForSource(bound) {
		t.Fatal("matching context and CFG identity was rejected")
	}

	changedContext := bound
	changedContext.ContextRevision = "changed-context"
	if result.Capability.ValidForSource(changedContext) {
		t.Fatal("changed context retained capability validity")
	}

	changedCFG := bound
	changedCFG.CFG.FunctionIdentity = "MAIN.ERB:2:@F"
	if result.Capability.ValidForSource(changedCFG) {
		t.Fatal("changed CFG identity retained capability validity")
	}

	sourceOnly := function
	sourceOnly.ContextRevision = ""
	sourceOnly.CFG.FunctionIdentity = ""
	if !result.Capability.ValidForSource(sourceOnly) {
		t.Fatal("source-only catalog fallback was rejected")
	}
}

func TestCFGAuthorityRejectsStaleExternalDependency(t *testing.T) {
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
	oldG := SummaryFunction{
		Name: "G", DefinitionIdentity: "MAIN.ERB:4", Header: "@G", RequestCapability: true,
		ClaimMayReturn: false, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "GOTO G"}}},
	}
	oldGResult := VerifySummaryClaims([]SummaryFunction{oldG}, nil)["G"]
	if oldGResult.Capability == nil {
		t.Fatal("old dependency capability was not issued")
	}
	oldF := SummaryFunction{
		Name: "F", DefinitionIdentity: "MAIN.ERB:1", Header: "@F", RequestCapability: true,
		ClaimMayReturn: false, CFG: graph.CFGCertificate{Nodes: []graph.Node{{Source: "CALL G"}, {Source: "RETURN"}}},
		Calls: map[int][]SummaryCall{0: {{Target: "G"}}},
	}
	oldFResult := VerifySummaryClaims([]SummaryFunction{oldF}, map[string]*SummaryCapability{"G": oldGResult.Capability})["F"]
	if oldFResult.Capability == nil {
		t.Fatal("caller capability was not issued")
	}
	authority := NewCFGAuthority(catalog, map[string]SummaryCallCapability{
		"F": {Capability: oldFResult.Capability, Revision: oldFResult.Capability.SourceRevision()},
	})
	if never, known := authority.ResolveNonReturning("F"); known || never {
		t.Fatalf("stale dependency retained non-return authority: %v/%v", never, known)
	}
}
