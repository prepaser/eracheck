package engine

import (
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"testing"

	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestSummaryPromotionCombinedParity(t *testing.T) {
	function := SummaryFunction{
		Name: "F", Header: "@F", ClaimCharacterCount: Constant(1),
		ClaimResources: map[string]value.Value{"$STATE:MAP:items": Constant(1)},
	}
	combined := newPromotionTestContext()
	separate := newPromotionTestContext()
	got := combined.promoteSummaryPosts([]SummaryFunction{function})
	wantCharacter := separate.promoteCharacterCountPosts([]SummaryFunction{function})
	wantResource := separate.promoteResourcePosts([]SummaryFunction{function})
	if len(got) != 1 || got[0] != "F" || len(wantCharacter) != 1 || len(wantResource) != 1 {
		t.Fatalf("changed = %v/%v/%v", got, wantCharacter, wantResource)
	}
	if !sameSummaryState(combined.states["F"], separate.states["F"]) {
		t.Fatal("combined promotion changed summary state")
	}
}

func TestSummaryPromotionNoOpInvalidSignatureAndDuplicateName(t *testing.T) {
	function := SummaryFunction{
		Name: "F", Header: "@F", ClaimCharacterCount: Constant(1),
		ClaimResources: map[string]value.Value{"$STATE:MAP:items": Constant(1)},
	}
	context := newPromotionTestContext()
	if len(context.promoteSummaryPosts([]SummaryFunction{function})) != 1 ||
		len(context.promoteSummaryPosts([]SummaryFunction{function})) != 0 {
		t.Fatal("unchanged promotion was reported as changed")
	}
	invalid := newPromotionTestContext()
	metadata := invalid.metadata["F"]
	metadata.signature = false
	invalid.metadata["F"] = metadata
	if changed := invalid.promoteSummaryPosts([]SummaryFunction{function}); len(changed) != 0 {
		t.Fatalf("invalid signature changed = %v", changed)
	}
	if invalid.states["F"].characterCountCertified || invalid.states["F"].resourcesCertified != nil {
		t.Fatal("invalid signature was certified")
	}
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{
		"MAIN.ERB": {{ID: 1, Line: 1, EndLine: 1, Text: "@F", Active: true}, {ID: 2, Line: 2, EndLine: 2, Text: "RETURN", Active: true}},
	}}
	function = testSummaryFunction("MAIN.ERB", reader.files["MAIN.ERB"], "F")
	function.CFG.Nodes = []graph.Node{{Source: "RETURN"}}
	function.RequestCapability, function.ClaimMayReturn = true, true
	verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
	if !verified.Capability.Valid() {
		t.Fatal("unique source did not issue a capability")
	}
	calls := map[string]SummaryCallCapability{"F": {Capability: verified.Capability, Revision: verified.Capability.SourceRevision()}}
	unique := NewCFGAuthority(graph.NewContext(proofsource.CompileDeclarations(reader)), calls)
	if available, known := unique.Resolve(policy.NameFunctions, "F"); !known || !available {
		t.Fatalf("unique function = %t/%t", available, known)
	}
	if nonReturning, known := unique.ResolveNonReturning("F"); !known || nonReturning {
		t.Fatalf("unique function returnability = %t/%t", nonReturning, known)
	}
	reader.files["MAIN.ERB"] = append(reader.files["MAIN.ERB"], proofsource.Line{ID: 3, Line: 3, EndLine: 3, Text: "@F", Active: true}, proofsource.Line{ID: 4, Line: 4, EndLine: 4, Text: "RETURN", Active: true})
	duplicate := NewCFGAuthority(graph.NewContext(proofsource.CompileDeclarations(reader)), calls)
	if available, known := duplicate.Resolve(policy.NameFunctions, "F"); known || available {
		t.Fatalf("duplicate source authorized a target = %t/%t", available, known)
	}
	if nonReturning, known := duplicate.ResolveNonReturning("F"); known || nonReturning {
		t.Fatal("duplicate source reused the unique function capability")
	}
}

func TestSummaryPromotionUsesNormalizedStateKey(t *testing.T) {
	context := newPromotionTestContext()
	function := SummaryFunction{
		Name: "f", Header: "@f", ClaimCharacterCount: Constant(1),
		ClaimResources: map[string]value.Value{"$STATE:MAP:items": Constant(1)},
	}
	if changed := context.promoteSummaryPosts([]SummaryFunction{function}); len(changed) != 1 || changed[0] != "F" {
		t.Fatalf("normalized promotion = %v", changed)
	}
	if !context.states["F"].characterCountCertified {
		t.Fatal("normalized state was not promoted")
	}
}

func newPromotionTestContext() *summaryVerificationContext {
	return &summaryVerificationContext{
		states: map[string]summaryState{
			"F": {
				characterCount:      Constant(1),
				characterCountKnown: true,
				resources:           map[string]value.Value{"$STATE:MAP:items": Constant(1)},
				resourcesKnown:      map[string]bool{"$STATE:MAP:items": true},
			},
		},
		metadata:   map[string]summaryParameterMetadata{"F": {signature: true}},
		nameCounts: map[string]int{"F": 1},
		callClaims: map[string]bool{"F": true},
	}
}

func (c *summaryVerificationContext) promoteCharacterCountPosts(functions []SummaryFunction) []string {
	var changed []string
	for _, function := range functions {
		if c.metrics != nil {
			c.metrics.promotions++
		}
		state := c.states[function.Name]
		certified := c.nameCounts[key(function.Name)] == 1 && c.signatureFor(function) &&
			c.callClaims[function.Name] && state.characterCountKnown &&
			state.characterCount == function.ClaimCharacterCount
		if state.characterCountCertified == certified {
			continue
		}
		state.characterCountCertified = certified
		c.states[function.Name] = state
		changed = append(changed, function.Name)
	}
	return changed
}

func (c *summaryVerificationContext) promoteResourcePosts(functions []SummaryFunction) []string {
	var changed []string
	for _, function := range functions {
		if c.metrics != nil {
			c.metrics.promotions++
		}
		state := c.states[function.Name]
		next := certifiedSummaryResources(function, state, c.signatureFor(function) && c.callClaims[function.Name])
		if sameStringSummaryKnown(state.resourcesCertified, next) {
			continue
		}
		state.resourcesCertified = next
		c.states[function.Name] = state
		changed = append(changed, function.Name)
	}
	return changed
}

func BenchmarkSummaryPromotionAllocations(b *testing.B) {
	function := SummaryFunction{
		Name: "F", Header: "@F", ClaimCharacterCount: Constant(1),
		ClaimResources: map[string]value.Value{"$STATE:MAP:items": Constant(1)},
	}
	for _, combined := range []bool{true, false} {
		b.Run(map[bool]string{true: "combined", false: "separate"}[combined], func(b *testing.B) {
			context := newPromotionTestContext()
			b.ReportAllocs()
			for b.Loop() {
				state := context.states["F"]
				state.characterCountCertified = false
				state.resourcesCertified = nil
				context.states["F"] = state
				if combined {
					context.promoteSummaryPosts([]SummaryFunction{function})
				} else {
					context.promoteCharacterCountPosts([]SummaryFunction{function})
					context.promoteResourcePosts([]SummaryFunction{function})
				}
			}
		})
	}
}
