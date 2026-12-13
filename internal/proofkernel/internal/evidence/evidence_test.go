package evidence

import "testing"

func summaryInput() SummaryCallProofInput {
	return SummaryCallProofInput{
		Name: "F", PolicyRevision: "policy-1", SyntaxRevision: "syntax-1", Profile: 2,
		Identity: "fixture.erb:1", SourceSHA256: digest(1), DefinitionSHA256: digest(2),
		ContextRevision: "context-1", CFGIdentity: "fixture.erb:1:@F", ContextSHA256: digest(3),
		Fields: 7, Expression: "ARG + 1", StateSeal: digest(4),
		ReturnExpressionProgram: []byte{1, 2, 3}, Parameters: []SummaryParameter{{Name: "ARG", Target: "ARG:0", Kind: 1}},
		State:        SummaryStateProjection{Effects: 3, MayReturn: true, ReturnKnown: true, ReturnValue: ValueProjection{Kind: 1, Min: 7, Max: 7}, Pure: true},
		Dependencies: []SummaryDependency{{Name: "G", Identity: "fixture.erb:4", SourceSHA256: digest(5), PolicyRevision: "policy-1", ProofSeal: digest(6)}},
	}
}

func digest(seed byte) string {
	const alphabet = "0123456789abcdef"
	result := make([]byte, 64)
	for index := range result {
		result[index] = alphabet[int(seed+byte(index))%len(alphabet)]
	}
	return string(result)
}

func TestSummaryCallProofIsOpaqueAndSourceBound(t *testing.T) {
	proof, ok := IssueSummaryCallProof(summaryInput())
	if !ok || !proof.Valid() {
		t.Fatal("valid summary proof was rejected")
	}
	if proof.Expression() != "ARG + 1" || len(proof.Dependencies()) != 1 {
		t.Fatalf("summary projection lost proof data: %#v", proof)
	}
	if !proof.MatchesSignature([]SummaryParameter{{Name: "ARG", Target: "ARG:0", Kind: 1}}, []byte{1, 2, 3}) {
		t.Fatal("matching signature was rejected")
	}
	if !proof.ReturnProgram().Valid() || proof.ReturnProgram().Source() != "ARG + 1" || proof.ReturnProgram().Digest() == "" {
		t.Fatal("typed return program was not retained")
	}
	if state := proof.State(); state.Effects != 3 || !state.ReturnKnown || state.ReturnValue.Min != 7 {
		t.Fatalf("typed state projection was not retained: %#v", state)
	}
	if proof.MatchesSignature([]SummaryParameter{{Name: "ARG", Target: "ARG:1", Kind: 1}}, []byte{1, 2, 3}) {
		t.Fatal("changed signature was accepted")
	}
	expectation := SummaryCallProofExpectation{
		Name: "F", PolicyRevision: "policy-1", SyntaxRevision: "syntax-1", Profile: 2, Identity: "fixture.erb:1",
		SourceSHA256: digest(1), ContextRevision: "context-1", CFGIdentity: "fixture.erb:1:@F", ContextSHA256: digest(3),
	}
	if !proof.Matches(expectation) {
		t.Fatal("matching summary context was rejected")
	}
	expectation.SourceSHA256 = digest(9)
	if proof.Matches(expectation) {
		t.Fatal("changed source was accepted by summary proof")
	}
	dependencies := proof.Dependencies()
	dependencies[0].Name = "OTHER"
	if proof.Dependencies()[0].Name != "G" {
		t.Fatal("dependency accessor exposed mutable proof state")
	}
}

func TestSummaryCallProofRejectsMalformedAndDuplicateDependencies(t *testing.T) {
	input := summaryInput()
	input.SourceSHA256 = "bad"
	if _, ok := IssueSummaryCallProof(input); ok {
		t.Fatal("malformed source digest was accepted")
	}
	input = summaryInput()
	input.Dependencies = append(input.Dependencies, input.Dependencies[0])
	if _, ok := IssueSummaryCallProof(input); ok {
		t.Fatal("duplicate dependency was accepted")
	}
	input = summaryInput()
	input.BatchRoot = "F"
	if _, ok := IssueSummaryCallProof(input); ok {
		t.Fatal("unfingerprinted batch root was accepted")
	}
}

func TestSummaryCallProofAcceptsRepeatedParameterNamesWithDistinctTargets(t *testing.T) {
	input := summaryInput()
	input.Parameters = []SummaryParameter{
		{Name: "ARG", Target: "ARG:0", Kind: 1},
		{Name: "ARG", Target: "ARG:1", Kind: 1},
	}
	if proof, ok := IssueSummaryCallProof(input); !ok || !proof.Valid() {
		t.Fatal("distinct source parameter slots were rejected")
	}
}

func TestSummaryCallProofAcceptsAnonymousBatchDefinition(t *testing.T) {
	input := summaryInput()
	input.BatchRoot = "CURRENTALIGN"
	input.Batch, _ = IssueSummaryBatchProjection([]SummaryBatchDependency{{Name: "CURRENTALIGN", DefinitionSHA256: digest(8)}}, digest(7))
	proof, ok := IssueSummaryCallProof(input)
	if !ok || !proof.Valid() {
		t.Fatal("anonymous batch definition was rejected")
	}
}

func TestStructuralProofsBindTheirParentData(t *testing.T) {
	cfg, ok := IssueCFGProof(CFGProofInput{
		FunctionIdentity: "fixture.erb:1:@F", SourceSHA256: digest(1), PolicyRevision: "policy-1",
		SyntaxRevision: "syntax-1", Profile: 1, NodeCount: 3, TopologySHA256: digest(2), AvailabilitySHA256: digest(3),
	})
	if !ok || !cfg.Valid() {
		t.Fatal("valid CFG proof was rejected")
	}
	alignment, ok := IssueAlignmentProof(AlignmentProofInput{CFGProof: cfg, Node: 2, ValueSHA256: digest(4), SourceSHA256: digest(1)})
	if !ok || !alignment.Valid() {
		t.Fatal("valid alignment proof was rejected")
	}
	if _, ok := IssueAlignmentProof(AlignmentProofInput{CFGProof: cfg, Node: 2, ValueSHA256: digest(4), SourceSHA256: digest(9)}); ok {
		t.Fatal("alignment proof crossed source boundary")
	}
	aggregate, ok := IssueAggregateProof(AggregateProofInput{
		PolicyRevision: "policy-1", SyntaxRevision: "syntax-1", Profile: 1,
		SourceSHA256: digest(1), Array: "A", Kind: 1, Axis: 1, Start: 0, End: 4,
		DeclarationSHA256: digest(2), SelectorsSHA256: digest(3), ElementsSHA256: digest(4), ResultSHA256: digest(5),
	})
	if !ok || !aggregate.Valid() || aggregate.End() != 4 {
		t.Fatal("valid aggregate proof was rejected")
	}
	aggregate.array = "OTHER"
	if aggregate.Valid() {
		t.Fatal("aggregate proof accepted a changed array")
	}
}

func TestPostAndPreservationProofsRequireSourceContext(t *testing.T) {
	post, ok := IssueSummaryPostProof(SummaryPostProofInput{
		Function: "F", SourceSHA256: digest(1), PolicyRevision: "policy-1", SyntaxRevision: "syntax-1", Kind: 1,
		Name: "VALUE", Parameter: -1, ValueSHA256: digest(2), ContextSHA256: digest(3),
	})
	if !ok || !post.Valid() || post.Function() != "F" {
		t.Fatal("valid post proof was rejected")
	}
	for _, mutate := range []func(*SummaryPostProof){
		func(p *SummaryPostProof) { p.sourceSHA256 = digest(9) },
		func(p *SummaryPostProof) { p.contextSHA256 = digest(9) },
	} {
		changed := post
		mutate(&changed)
		if changed.Valid() {
			t.Fatal("post proof accepted changed source or context")
		}
	}
	preservation, ok := IssueSummaryPreservationProof(SummaryPreservationProofInput{
		Function: "F", SourceSHA256: digest(1), PolicyRevision: "policy-1", SyntaxRevision: "syntax-1",
		ContextSHA256: digest(3), MutationSHA256: digest(4), ScopedWritesSHA256: digest(5),
	})
	if !ok || !preservation.Valid() || preservation.RefMask() != 0 {
		t.Fatal("valid preservation proof was rejected")
	}
	for _, mutate := range []func(*SummaryPreservationProof){
		func(p *SummaryPreservationProof) { p.sourceSHA256 = digest(9) },
		func(p *SummaryPreservationProof) { p.contextSHA256 = digest(9) },
	} {
		changed := preservation
		mutate(&changed)
		if changed.Valid() {
			t.Fatal("preservation proof accepted changed source or context")
		}
	}
}

func TestSummaryBatchProjectionIsSealedAndShared(t *testing.T) {
	entries := []SummaryBatchDependency{
		{Name: "G", Identity: "b.erb:1", DefinitionSHA256: digest(7), Debug: true, Calls: []string{"F"}},
		{Name: "F", Identity: "a.erb:1", DefinitionSHA256: digest(8), Calls: []string{"G"}},
	}
	batch, ok := IssueSummaryBatchProjection(entries, digest(9))
	if !ok {
		t.Fatal("valid batch was rejected")
	}
	input := summaryInput()
	input.Batch, input.BatchRoot = batch, "F"
	f, ok := IssueSummaryCallProof(input)
	if !ok || !f.Valid() {
		t.Fatal("valid batch proof was rejected")
	}
	input.Name, input.BatchRoot = "G", "G"
	g, ok := IssueSummaryCallProof(input)
	if !ok || !g.Valid() || f.batch.data != g.batch.data {
		t.Fatal("batch was not shared between proofs")
	}
	entries[1].Calls[0] = "CHANGED"
	entries[1].Identity = "changed"
	got := f.BatchDependencies()
	if len(got) != 2 || got[0].Name != "F" || got[0].Identity != "a.erb:1" || got[0].Calls[0] != "G" || f.BatchFingerprint() != digest(9) {
		t.Fatalf("batch source projection changed: %#v", got)
	}
	got[0].Calls[0] = "CHANGED"
	got[1].Identity = "changed"
	if !f.Valid() || f.BatchDependencies()[0].Calls[0] != "G" || f.BatchDependencies()[1].Identity != "b.erb:1" {
		t.Fatal("accessor exposed mutable batch state")
	}

	for _, mutate := range []func([]SummaryBatchDependency){
		func(entries []SummaryBatchDependency) { entries[0].Name = "OTHER" },
		func(entries []SummaryBatchDependency) { entries[0].Identity = "other.erb:1" },
		func(entries []SummaryBatchDependency) { entries[0].DefinitionSHA256 = digest(6) },
		func(entries []SummaryBatchDependency) { entries[0].Debug = !entries[0].Debug },
		func(entries []SummaryBatchDependency) { entries[0].Calls[0] = "OTHER" },
	} {
		changed := f.BatchDependencies()
		mutate(changed)
		other, ok := IssueSummaryBatchProjection(changed, digest(9))
		if !ok {
			t.Fatal("changed batch was rejected")
		}
		modified := f
		modified.batch = other
		if modified.Valid() {
			t.Fatal("proof accepted a changed dependency projection")
		}
	}
	other, ok := IssueSummaryBatchProjection(f.BatchDependencies(), digest(6))
	if !ok {
		t.Fatal("changed fingerprint was rejected")
	}
	modified := f
	modified.batch = other
	if modified.Valid() {
		t.Fatal("proof accepted a changed batch fingerprint")
	}
	modified = f
	modified.batchRoot = "G"
	if modified.Valid() {
		t.Fatal("proof accepted a changed root")
	}
	input.BatchRoot = "MISSING"
	if _, ok := IssueSummaryCallProof(input); ok {
		t.Fatal("missing batch root was accepted")
	}
}

func TestSummaryBatchProjectionRejectsMalformedDependencies(t *testing.T) {
	valid := []SummaryBatchDependency{{Name: "F", DefinitionSHA256: digest(1), Calls: []string{"G"}}}
	for _, values := range [][]SummaryBatchDependency{
		nil,
		{{Name: "", DefinitionSHA256: digest(1)}},
		{{Name: "F", DefinitionSHA256: "bad"}},
		{{Name: "F", DefinitionSHA256: digest(1)}, {Name: "F", DefinitionSHA256: digest(2)}},
		{{Name: "F", DefinitionSHA256: digest(1), Calls: []string{"G", "G"}}},
		{{Name: "F", DefinitionSHA256: digest(1), Calls: []string{""}}},
	} {
		if _, ok := IssueSummaryBatchProjection(values, digest(2)); ok {
			t.Fatalf("malformed batch was accepted: %#v", values)
		}
	}
	if _, ok := IssueSummaryBatchProjection(valid, "bad"); ok {
		t.Fatal("malformed fingerprint was accepted")
	}
}
