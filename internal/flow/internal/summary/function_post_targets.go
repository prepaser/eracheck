package summary

import (
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

type functionPostTargets struct {
	resources       map[string]bool
	characterSeeded bool
}

func summaryFunctionPostTargets(
	plan functionSemanticPlan,
	effects map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	trackCharacter bool,
	profiles ...pkvalue.EngineProfile,
) functionPostTargets {
	targets := map[string]bool{}
	characterSeeded := false
	for index, node := range plan.flow.Nodes {
		if node.Source < 0 || int(node.Source) >= plan.source.LineCount() {
			continue
		}
		ir := plan.source.Line(int(node.Source))
		for target := range summaryResourcePostTargets(ir, profiles...) {
			targets[target] = true
		}
		if trackCharacter && ir.Statement().Command == "DELALLCHARA" {
			characterSeeded = true
		}
		for _, invocation := range plan.NodeInvocationsAt(index, node, invocations) {
			summary, ok := effects[invocation.Target]
			if !ok || invocation.Optional || invocation.Tail {
				continue
			}
			for target := range summary.CertifiedPost.Resources {
				targets[target] = true
			}
			if trackCharacter && !characterSeeded &&
				summary.Certified&flowcall.SummaryCertifiedCharacterCount != 0 && flowcall.SummaryCharacterCountValue(summary).IsConstant() {
				characterSeeded = true
			}
		}
	}
	if len(targets) == 0 {
		targets = nil
	}
	return functionPostTargets{resources: targets, characterSeeded: characterSeeded}
}
