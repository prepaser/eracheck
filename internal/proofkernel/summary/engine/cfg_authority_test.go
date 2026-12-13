package engine

import (
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"testing"

	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

const knownFunctionHeader = "@KNOWN"

type cfgAuthorityReader struct {
	files map[string][]proofsource.Line
	paths []string
}

func (r cfgAuthorityReader) FileCount() int               { return len(r.paths) }
func (r cfgAuthorityReader) FileIdentity(file int) string { return r.paths[file] }
func (r cfgAuthorityReader) FileLineCount(file int) int   { return len(r.files[r.paths[file]]) }
func (r cfgAuthorityReader) FileLine(file, line int) proofsource.Line {
	return r.files[r.paths[file]][line]
}

func TestCFGAuthorityRejectsDuplicateAndAmbiguousFunctions(t *testing.T) {
	reader := cfgAuthorityReader{
		paths: []string{"MAIN.ERB"},
		files: map[string][]proofsource.Line{"MAIN.ERB": {
			{Text: "@Foo", Active: true, ID: 1},
			{Text: "@FOO", Active: true, ID: 2},
			{Text: "@BAR", Active: true, ID: 3, ConditionalDepth: 1},
		}},
	}
	catalog := graph.NewContext(proofsource.CompileDeclarations(reader))
	authority := NewCFGAuthority(catalog, nil)
	if available, known := authority.Resolve(policy2.NameFunctions, "Foo"); known || available {
		t.Fatalf("duplicate folded function = %v/%v", available, known)
	}
	if available, known := authority.Resolve(policy2.NameFunctions, "BAR"); known || available {
		t.Fatalf("ambiguous function = %v/%v", available, known)
	}
	if _, known := authority.Resolve(policy2.NameLabels, "Foo"); known {
		t.Fatal("function authority decided a label")
	}
}

func TestForSourceCatalogAuthenticatesPerFileIncompleteHeaders(t *testing.T) {
	reader := cfgAuthorityReader{
		paths: []string{"KNOWN.ERB", "MAYBE.ERB"},
		files: map[string][]proofsource.Line{
			"KNOWN.ERB": {{Text: knownFunctionHeader, Active: true, ID: 1}},
			"MAYBE.ERB": {{Text: "@MAYBE", Active: true, ID: 2, ConditionalDepth: 1}},
		},
	}
	catalog := graph.NewContext(proofsource.CompileDeclarations(reader))
	authority := NewCFGAuthority(catalog, nil)
	if available, known := authority.Resolve(policy2.NameFunctions, "KNOWN"); !known || !available {
		t.Fatalf("complete file function = %v/%v", available, known)
	}
	if available, known := authority.Resolve(policy2.NameFunctions, "MAYBE"); available || known {
		t.Fatalf("conditional file function = %v/%v", available, known)
	}
}

func TestCFGAuthorityPreservesExactFunctionSpelling(t *testing.T) {
	policy := policy2.NamePolicy{Variables: policy2.NameMatchExact, Functions: policy2.NameMatchExact, Labels: policy2.NameMatchExact, Configured: true}
	reader := cfgAuthorityReader{
		paths: []string{"MAIN.ERB"},
		files: map[string][]proofsource.Line{"MAIN.ERB": {
			{Text: "@Foo", Active: true, ID: 1},
		}},
	}
	catalog := graph.NewContext(proofsource.CompileDeclarations(reader, policy))
	authority := NewCFGAuthority(catalog, nil)
	if available, known := authority.Resolve(policy2.NameFunctions, "Foo"); !known || !available {
		t.Fatalf("exact function = %v/%v", available, known)
	}
	if available, known := authority.Resolve(policy2.NameFunctions, "FOO"); !known || available {
		t.Fatalf("mismatched exact function = %v/%v", available, known)
	}
	if nonReturning, known := authority.ResolveNonReturning("Foo"); known || nonReturning {
		t.Fatalf("uncertified summary = %v/%v", nonReturning, known)
	}
}

func TestCFGAvailabilityScopesSummaryState(t *testing.T) {
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{
		"MAIN.ERB": {{ID: 1, Line: 1, EndLine: 1, Text: knownFunctionHeader, Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: "$AGAIN", Active: true},
			{ID: 3, Line: 3, EndLine: 3, Text: "GOTO AGAIN", Active: true}},
	}}
	catalog := graph.NewContext(proofsource.CompileDeclarations(reader))
	base := NewCFGAuthority(catalog, nil)
	again := NewCFGAuthority(catalog, nil)
	if available, known := again.Resolve(policy2.NameFunctions, "KNOWN"); !known || !available {
		t.Fatalf("reused availability = %v/%v", available, known)
	}
	function := testSummaryFunction("MAIN.ERB", reader.files["MAIN.ERB"], "KNOWN")
	function.CFG.Nodes = []graph.Node{{Source: "$AGAIN"}, {Source: "GOTO AGAIN"}}
	function.RequestCapability = true
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["KNOWN"]
	if !verified.Capability.Valid() || verified.Fields&SummaryMayReturn == 0 {
		t.Fatal("nonreturning source did not issue a capability")
	}
	withSummary := NewCFGAuthority(catalog, map[string]SummaryCallCapability{"KNOWN": {Capability: verified.Capability, Revision: verified.Capability.SourceRevision()}})
	if available, known := withSummary.Resolve(policy2.NameFunctions, "KNOWN"); !known || !available {
		t.Fatalf("component availability = %v/%v", available, known)
	}
	if nonReturning, known := withSummary.ResolveNonReturning("KNOWN"); !known || !nonReturning {
		t.Fatalf("component nonreturning summary = %v/%v", nonReturning, known)
	}
	if nonReturning, known := base.ResolveNonReturning("KNOWN"); known || nonReturning {
		t.Fatal("component summary state modified the original authority")
	}
	catalog.Release()
	if _, known := NewCFGAuthority(catalog, nil).Resolve(policy2.NameFunctions, "KNOWN"); known {
		t.Fatal("released source catalog reused cached availability")
	}
	if _, known := base.Resolve(policy2.NameFunctions, "KNOWN"); known {
		t.Fatal("released source catalog retained an old authority")
	}
}

func TestForSourceSnapshotOwnsReaderRows(t *testing.T) {
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{
		"MAIN.ERB": {{ID: 1, Line: 1, Text: "@KNOWN", Active: true}},
	}}
	catalog := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	if catalog == nil {
		t.Fatal("source snapshot was not compiled")
	}
	reader.files["MAIN.ERB"][0].Text = "@OTHER"
	authority := NewCFGAuthority(catalog, nil)
	if available, known := authority.Resolve(policy2.NameFunctions, "KNOWN"); !known || !available {
		t.Fatalf("snapshot changed with source reader: %v/%v", available, known)
	}
	if available, known := authority.Resolve(policy2.NameFunctions, "OTHER"); available || !known {
		t.Fatalf("snapshot retained mutated source name: %v/%v", available, known)
	}
	changed := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	if changed == nil || changed.SourceCatalog().Digest() == catalog.SourceCatalog().Digest() || changed.SourceCatalog().SourceRevision() == catalog.SourceCatalog().SourceRevision() {
		t.Fatal("changed source snapshot retained the original digest")
	}
}

func TestCFGAuthorityRejectsForgedAvailabilityAndNonReturn(t *testing.T) {
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{
		"MAIN.ERB": {{ID: 1, Line: 1, EndLine: 1, Text: knownFunctionHeader, Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: "RETURN", Active: true}},
	}}
	authority := NewCFGAuthority(graph.NewContext(proofsource.CompileDeclarations(reader)), nil)
	certificate := graph.CFGCertificate{
		Authority: authority, Available: map[string]bool{"FORGED": true},
		NonReturningTargets: map[string]bool{"KNOWN": true}, NonReturning: []bool{true},
		Nodes: []graph.Node{{Source: "TRYCCALL FORGED"}, {Source: "PRINTL success"}, {Source: "CATCH"},
			{Source: "PRINTL fallback"}, {Source: "ENDCATCH"}, {Source: "CALL KNOWN"}, {Source: "PRINTL reachable"}},
	}
	reachable := Reachable(certificate)
	if !reachable[3] || !reachable[6] {
		t.Fatalf("raw availability or non-return flags removed a source edge: %v", reachable)
	}
}

func TestCFGAuthorityPreservesFallthroughForUnavailableJumpTargets(t *testing.T) {
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{
		"MAIN.ERB": {{ID: 1, Line: 1, EndLine: 1, Text: knownFunctionHeader, Active: true}},
	}}
	authority := NewCFGAuthority(graph.NewContext(proofsource.CompileDeclarations(reader)), nil)
	for _, test := range []struct {
		name  string
		nodes []graph.Node
	}{
		{name: "try-jump", nodes: []graph.Node{{Source: "TRYJUMP ABSENT"}, {Source: "PRINTL fallthrough"}}},
		{name: "try-jump-form", nodes: []graph.Node{{Source: "TRYJUMPFORM ABSENT"}, {Source: "PRINTL fallthrough"}}},
		{name: "try-jump-list", nodes: []graph.Node{{Source: "TRYJUMPLIST"}, {Source: "FUNC ABSENT"}, {Source: "ENDFUNC"}, {Source: "PRINTL fallthrough"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			reachable := Reachable(graph.CFGCertificate{
				Authority: authority, Available: map[string]bool{"ABSENT": true}, Nodes: test.nodes,
			})
			if len(reachable) <= 1 || !reachable[len(reachable)-1] {
				t.Fatalf("forged availability removed fallthrough: %v", reachable)
			}
		})
	}
}

func TestCFGAuthorityPreservesFallthroughForPolicyMismatch(t *testing.T) {
	policy := policy2.NamePolicy{Variables: policy2.NameMatchExact, Functions: policy2.NameMatchExact, Labels: policy2.NameMatchExact, Configured: true}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{
		"MAIN.ERB": {{ID: 1, Line: 1, EndLine: 1, Text: "@ABSENT", Active: true}},
	}}
	authority := NewCFGAuthority(graph.NewContext(proofsource.CompileDeclarations(reader, policy)), nil)
	reachable := Reachable(graph.CFGCertificate{
		Authority: authority, Available: map[string]bool{"ABSENT": true},
		Nodes: []graph.Node{{Source: "TRYJUMP ABSENT"}, {Source: "PRINTL fallthrough"}},
	})
	if !reachable[1] {
		t.Fatalf("policy-mismatched authority removed fallthrough: %v", reachable)
	}
}

func TestCFGAuthorityPreservesUnknownFirstTryListCandidate(t *testing.T) {
	reader := cfgAuthorityReader{
		paths: []string{"MAYBE-A.ERB", "MAYBE-B.ERB", "STOP.ERB"},
		files: map[string][]proofsource.Line{
			"MAYBE-A.ERB": {{ID: 1, Line: 1, EndLine: 1, Text: "@MAYBE", Active: true}},
			"MAYBE-B.ERB": {{ID: 2, Line: 1, EndLine: 1, Text: "@MAYBE", Active: true}},
			"STOP.ERB": {
				{ID: 3, Line: 1, EndLine: 1, Text: "@STOP", Active: true},
				{ID: 4, Line: 2, EndLine: 2, Text: "$AGAIN", Active: true},
				{ID: 5, Line: 3, EndLine: 3, Text: "GOTO AGAIN", Active: true},
			},
		},
	}
	lines := reader.files["STOP.ERB"]
	function := testSummaryFunction("STOP.ERB", lines, "STOP")
	function.CFG.Nodes = []graph.Node{{Source: "$AGAIN"}, {Source: "GOTO AGAIN"}}
	function.RequestCapability = true
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["STOP"]
	if verified.Capability == nil || verified.Fields&SummaryMayReturn == 0 {
		t.Fatal("missing source-certified non-return capability")
	}
	summaries := map[string]SummaryCallCapability{"STOP": {
		Capability: verified.Capability, Revision: verified.Capability.SourceRevision(),
	}}
	authority := NewCFGAuthority(graph.NewContext(proofsource.CompileDeclarations(reader)), summaries)
	for _, command := range []string{"TRYCALLLIST", "TRYJUMPLIST"} {
		t.Run(command, func(t *testing.T) {
			reachable := Reachable(graph.CFGCertificate{
				Authority: authority, Available: map[string]bool{"MAYBE": true, "STOP": true},
				Nodes: []graph.Node{
					{Source: command}, {Source: "FUNC MAYBE"}, {Source: "FUNC STOP"},
					{Source: "ENDFUNC"}, {Source: "PRINTL fallthrough"},
				},
			})
			if !reachable[4] {
				t.Fatalf("unknown first candidate removed fallthrough: %v", reachable)
			}
		})
	}
}

func TestCFGAuthorityBindsNonReturnToCurrentSourceAndProfile(t *testing.T) {
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{
		"MAIN.ERB": {{ID: 1, Line: 1, EndLine: 1, Text: "@STOP", Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: "$AGAIN", Active: true},
			{ID: 3, Line: 3, EndLine: 3, Text: "GOTO AGAIN", Active: true}},
	}}
	lines := reader.files["MAIN.ERB"]
	function := testSummaryFunction("MAIN.ERB", lines, "STOP")
	function.CFG.Nodes = []graph.Node{{Source: "$AGAIN"}, {Source: "GOTO AGAIN"}}
	function.RequestCapability = true
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["STOP"]
	if verified.Capability == nil || verified.Fields&SummaryMayReturn == 0 {
		t.Fatal("missing source-certified non-return capability")
	}
	summaries := map[string]SummaryCallCapability{"STOP": {Capability: verified.Capability, Revision: verified.Capability.SourceRevision()}}
	catalog := graph.NewContext(proofsource.CompileDeclarations(reader))
	authority := NewCFGAuthority(catalog, summaries)
	if never, known := authority.ResolveNonReturning("STOP"); !known || !never {
		t.Fatalf("source non-return = %v/%v", never, known)
	}
	if _, known := NewCFGAuthority(catalog, summaries, value.EngineEmueraEM).ResolveNonReturning("STOP"); known {
		t.Fatal("cross-profile capability authorized non-return")
	}
	reader.files["MAIN.ERB"][2].Text = "RETURN"
	if _, known := authority.ResolveNonReturning("STOP"); known {
		t.Fatal("changed reader retained an existing non-return authority")
	}
	if _, known := NewCFGAuthority(graph.NewContext(proofsource.CompileDeclarations(reader)), summaries).ResolveNonReturning("STOP"); known {
		t.Fatal("changed function body retained non-return authority")
	}
}

func testSummaryFunction(identity string, lines []proofsource.Line, name string) SummaryFunction {
	snapshot, ok := proofsource.InspectFileFunctionSnapshot(identity, lines, name, defaultNamePolicy())
	if !ok {
		panic("invalid test function: " + name)
	}
	return summaryFunctionFromInspection(snapshot)
}

func TestCFGAuthenticatesAmbiguousLabelPresence(t *testing.T) {
	for _, ambiguous := range []bool{false, true} {
		lines := []proofsource.Line{
			{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: "#DIM USER_N", Active: true},
			{ID: 3, Line: 3, EndLine: 3, Text: "TRYGOTO TARGET", Active: true},
			{ID: 4, Line: 4, EndLine: 4, Text: "RETURN", Active: true},
			{ID: 5, Line: 5, EndLine: 5, Text: "$TARGET", Active: true, Ambiguous: ambiguous},
			{ID: 6, Line: 6, EndLine: 6, Text: "RETURN", Active: true},
		}
		reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{"MAIN.ERB": lines}}
		ctx := graph.NewContext(proofsource.CompileDeclarations(reader))
		authority := NewCFGAuthority(ctx, nil)
		function, ok := CurrentSourceFunction(authority, "MAIN")
		if !ok {
			t.Fatal("source function unavailable")
		}
		reachable := Reachable(function.CFG)
		if len(reachable) < 3 || reachable[2] != ambiguous {
			t.Fatalf("ambiguous=%v reachability=%v", ambiguous, reachable)
		}
		ctx.Release()
	}
}
