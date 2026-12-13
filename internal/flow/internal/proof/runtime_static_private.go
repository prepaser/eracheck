package proof

import (
	"strconv"
	"strings"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func runtimeStaticPrivateCandidate(node flowcfg.Node, invocation flowcall.SummaryInvocation, summary flowcall.Summary, fact string) bool {
	ir := flowcfg.CfgNodeIR(node)
	owner := flowir.StatementFunctionOwner(ir)
	if invocation.Optional || invocation.Tail || owner == "" || !ir.NamePolicy().Equal(pkpolicy.NameFunctions, owner, invocation.Target) ||
		summary.Capability == nil || !summary.Capability.ValidForRevision(summary.SourceRevision) || len(invocation.Args) != 1 {
		return false
	}
	if _, err := strconv.Atoi(strings.TrimSpace(invocation.Args[0])); err != nil {
		return false
	}
	names, ok := flowir.StaticPrivateNames(ir)
	if !ok {
		return false
	}
	fact = strings.TrimPrefix(fact, flowvalue.AbstractArrayPrefix)
	fact = strings.TrimSuffix(fact, ":0")
	for _, name := range names {
		if fact == name {
			return true
		}
	}
	return false
}

func (v runtimeFactLineageVerifier) runtimeStaticPrivatePost(node flowcfg.Node, invocation flowcall.SummaryInvocation, summary flowcall.Summary, fact string) (pklineage.RuntimeFactCallWitness, bool) {
	if !runtimeStaticPrivateCandidate(node, invocation, summary, fact) {
		return pklineage.RuntimeFactCallWitness{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	site, ok := v.RuntimeFactBoundCallSiteWitness(ir, node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(node))
	if !ok {
		return pklineage.RuntimeFactCallWitness{}, false
	}
	site.FunctionOwner = flowir.StatementFunctionOwner(ir)
	site.BindProfile()
	value, ok := pklineage.StaticPrivateCallPost(site, summary.Capability, summary.SourceRevision, fact)
	if !ok {
		return pklineage.RuntimeFactCallWitness{}, false
	}
	return pklineage.RuntimeFactCallWitness{Site: site, Fact: fact, Value: value, Revision: summary.SourceRevision,
		PostKind: pklineage.RuntimeFactCallPostStaticPrivate, Capability: summary.Capability}, true
}
