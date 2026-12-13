package proof

import (
	"strconv"
	"strings"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
)

func runtimeFactGlobalFormalPost(node flowcfg.Node, invocation flowcall.SummaryInvocation, summary flowcall.Summary, fact string, expected flowvalue.Value) (pklineage.RuntimeFactCallWitness, bool) {
	if invocation.Optional || invocation.Tail || summary.Capability == nil || !summary.Capability.ValidForRevision(summary.SourceRevision) ||
		len(invocation.Args) != summary.ParameterCount {
		return pklineage.RuntimeFactCallWitness{}, false
	}
	site, ok := flowcertificate.RuntimeFactCallSiteWitness(flowcfg.CfgNodeIR(node), node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(node))
	if !ok {
		return pklineage.RuntimeFactCallWitness{}, false
	}
	for index, raw := range invocation.Args {
		value, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil {
			return pklineage.RuntimeFactCallWitness{}, false
		}
		target, found := summary.Capability.GlobalFormalBinding(index)
		if !found || fact != target && !(strings.HasSuffix(target, ":0") && fact == strings.TrimSuffix(strings.TrimPrefix(target, "$ARRAY:"), ":0")) {
			continue
		}
		actual := flowvalue.Constant(value)
		if expected.Tracked() && !flowvalue.SameProofValue(actual, expected) {
			return pklineage.RuntimeFactCallWitness{}, false
		}
		return pklineage.RuntimeFactCallWitness{Site: site, Fact: fact, Value: flowcertificate.KernelProofValue(actual),
			Revision: summary.SourceRevision, PostKind: pklineage.RuntimeFactCallPostGlobalFormal, Parameter: index, Capability: summary.Capability}, true
	}
	return pklineage.RuntimeFactCallWitness{}, false
}
