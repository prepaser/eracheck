package summary

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestSummaryFunctionPostTargetsParity(t *testing.T) {
	plan, effects, invocations := functionPostTargetsFixture()
	combined := summaryFunctionPostTargets(plan, effects, invocations, true)
	resources := legacySummaryResourcePostTargets(plan, effects, invocations)
	character := legacySummaryCharacterCountSeeded(plan, effects, invocations)
	if !sameStringBoolSet(combined.resources, resources) || combined.characterSeeded != character {
		t.Fatalf("combined = %#v/%t, legacy = %#v/%t", combined.resources, combined.characterSeeded, resources, character)
	}
}

func TestSummaryFunctionPostTargetsWithoutCharacterSeeding(t *testing.T) {
	plan, effects, invocations := functionPostTargetsFixture()
	got := summaryFunctionPostTargets(plan, effects, invocations, false)
	if got.characterSeeded || len(got.resources) != 1 || !got.resources["$STATE:MAP:items"] {
		t.Fatalf("post targets = %#v", got)
	}
}

func BenchmarkSummaryFunctionPostTargets(b *testing.B) {
	plan, effects, invocations := functionPostTargetsFixture()
	b.Run("combined", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = summaryFunctionPostTargets(plan, effects, invocations, true)
		}
	})
	b.Run("separate", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = legacySummaryResourcePostTargets(plan, effects, invocations)
			_ = legacySummaryCharacterCountSeeded(plan, effects, invocations)
		}
	})
}

func functionPostTargetsFixture() (functionSemanticPlan, map[string]flowcall.Summary, map[flowir.Location][]flowcall.SummaryInvocation) {
	at := flowir.Location{File: "post-targets.erb", Line: 1, Column: 1}
	source := summaryTestSource(at.File, []string{"CALL LEAF"})
	plan := functionSemanticPlan{
		flow:   flowcall.SummaryControlFlow{Nodes: []flowcall.SummaryControlFlowNode{{Source: 0}}},
		source: source,
	}
	count := flowvalue.Constant(1)
	effects := map[string]flowcall.Summary{"LEAF": {
		Certified:      flowcall.SummaryCertifiedCharacterCount,
		CharacterCount: &count,
		CertifiedPost:  flowcall.PostValueCertification{Resources: map[string]bool{"$STATE:MAP:items": true}},
	}}
	invocations := map[flowir.Location][]flowcall.SummaryInvocation{at: {{Target: "LEAF"}}}
	return plan, effects, invocations
}

func legacySummaryCharacterCountSeeded(
	plan functionSemanticPlan,
	effects map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
) bool {
	for index, node := range plan.flow.Nodes {
		if node.Source < 0 || int(node.Source) >= plan.source.LineCount() {
			continue
		}
		ir := plan.source.Line(int(node.Source))
		if ir.Statement().Command == "DELALLCHARA" {
			return true
		}
		for _, invocation := range floweval.SummaryNodeInvocations(node, plan.source, invocations) {
			summary, ok := effects[invocation.Target]
			if ok && !invocation.Optional && !invocation.Tail &&
				summary.Certified&flowcall.SummaryCertifiedCharacterCount != 0 && flowcall.SummaryCharacterCountValue(summary).IsConstant() {
				return true
			}
		}
		_ = index
	}
	return false
}

func legacySummaryResourcePostTargets(
	plan functionSemanticPlan,
	effects map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
) map[string]bool {
	targets := map[string]bool{}
	for index, node := range plan.flow.Nodes {
		if node.Source < 0 || int(node.Source) >= plan.source.LineCount() {
			continue
		}
		ir := plan.source.Line(int(node.Source))
		for target := range summaryResourcePostTargets(ir) {
			targets[target] = true
		}
		for _, invocation := range floweval.SummaryNodeInvocations(node, plan.source, invocations) {
			summary, ok := effects[invocation.Target]
			if !ok || invocation.Optional || invocation.Tail {
				continue
			}
			for target := range summary.CertifiedPost.Resources {
				targets[target] = true
			}
		}
		_ = index
	}
	if len(targets) == 0 {
		return nil
	}
	return targets
}

func sameStringBoolSet(left, right map[string]bool) bool {
	if len(left) != len(right) {
		return false
	}
	for name, value := range left {
		if right[name] != value {
			return false
		}
	}
	return true
}
