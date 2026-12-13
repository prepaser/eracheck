package certificate

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"github.com/prepaser/eracheck/internal/model"
)

func RuntimeFactCertifiedSummary(summary flowcall.Summary) bool {
	if !flowcall.AbstractWritesCertified(summary) || summary.Certified&flowcall.SummaryCertifiedControl == 0 || !summary.MayReturn ||
		summary.Certified&(flowcall.SummaryCertifiedEffects|flowcall.SummaryCertifiedUnknownEffects) != flowcall.SummaryCertifiedEffects|flowcall.SummaryCertifiedUnknownEffects {
		return false
	}
	return true
}

func RuntimeFlowFactTarget(target model.ActualOperand) string {
	name := RuntimeMutationTarget(target)
	if name == "" {
		return ""
	}
	if target.Kind == model.ActualElement {
		return flowvalue.AbstractArrayPrefix + name
	}
	return name
}
