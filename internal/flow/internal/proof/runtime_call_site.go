package proof

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func runtimeFactOptionalPostStateAuthenticated(node flowcfg.Node, invocation flowcall.SummaryInvocation, summary flowcall.Summary) bool {
	return flowir.Key(node.Command()) == "TRYCALL" && invocation.DefinitelyPresent &&
		summary.Capability.ValidForRevision(summary.SourceRevision) &&
		runtimeFactAuthenticatedCallSite(node, invocation)
}

func runtimeFactAuthenticatedCallSite(node flowcfg.Node, invocation flowcall.SummaryInvocation) bool {
	return flowcertificate.RuntimeFactAuthenticatedCallIR(flowcfg.CfgNodeIR(node), node.Command(), invocation, flowcfg.CfgNodeSyntaxPolicy(node))
}

func runtimeFactInvocationForNode(node flowcfg.Node, invocation flowcall.SummaryInvocation) flowcall.SummaryInvocation {
	ir := flowcfg.CfgNodeIR(node)
	return flowcertificate.NormalizeInvocationWithOwner(invocation, ir.NamePolicy(), flowir.StatementFunctionOwner(ir))
}
