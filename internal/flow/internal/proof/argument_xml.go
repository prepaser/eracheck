package proof

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

func (g *argumentGuard) xmlSuppressed() bool {
	if g.ctx.runtimeProof == nil || g.changed {
		return true
	}
	switch g.check.ArgumentGuard {
	case model.ArgumentGuardXMLGetXPath:
		return g.ctx.xmlGetDiagnosticOutcome(g.at, g.node, flowir.Key(g.name), g.args, g.callState).failure != domainXMLXPath
	case model.ArgumentGuardXMLInlineDocument:
		if len(g.args) == 0 {
			return true
		}
		if flowir.Key(g.name) == "XML_GET" {
			return g.ctx.xmlGetDiagnosticOutcome(g.at, g.node, "XML_GET", g.args, g.callState).failure != domainXMLDocument
		}
		base := strings.TrimSuffix(flowir.Key(g.name), "_BYNAME")
		if base == "XML_ADDNODE" || base == "XML_ADDATTRIBUTE" || base == "XML_SET" {
			return g.xmlFailureSuppressed(domainXMLDocument)
		}
		if flowir.Key(g.name) == "XML_REPLACE" {
			if len(g.args) < 3 || !g.args[2].Parsed || floweval.ExpressionHasStateMutation(g.args[2].Arena, g.args[2].Expression) || floweval.ExpressionHasUnsafeCall(g.args[2].Arena, g.args[2].Expression, g.callState) {
				return true
			}
			payload, known := g.value(2)
			if !known || payload.Kind != flowvalue.StringValue || !xmlproof.ValidLiteralXMLDocument(payload.Text) {
				return true
			}
		}
		document, known := g.value(0)
		return !known || document.Kind != flowvalue.StringValue || !xmlproof.InvalidXMLDocument(document.Text)
	case model.ArgumentGuardXMLDocumentPayload:
		if len(g.args) < 2 {
			return true
		}
		if g.check.Site == 0 && flowir.Key(g.node.Command()) == flowir.Key(g.name) {
			if outcome, ok := evidenceAt[domainOutcome](g.ctx.outcomes, g.at); ok && outcome.Failed() {
				return outcome.failure&domainXMLDocument == 0
			}
		}
		if !g.args[0].Parsed || floweval.ExpressionHasStateMutation(g.args[0].Arena, g.args[0].Expression) || floweval.ExpressionHasUnsafeCall(g.args[0].Arena, g.args[0].Expression, g.callState) {
			return true
		}
		id, idKnown := g.value(0)
		payload, payloadKnown := g.value(1)
		if !idKnown || !payloadKnown || payload.Kind != flowvalue.StringValue || !xmlproof.InvalidXMLDocument(payload.Text) {
			return true
		}
		resource, ok := floweval.ResourceStateKeyValueForProfile(contracts.BuiltinResourceXML, id, flowcertificate.KernelProofProfile(g.state))
		if !ok {
			return true
		}
		present, found := g.callState.LookupFact(flowstate.NewFactKey(resource))
		return !found || !present.IsConstant() || present.Min != 0 || !g.ctx.FactLineage().VerifyOrigin(g.at, resource, present)
	case model.ArgumentGuardXMLInsertion:
		if len(g.args) < 3 {
			return true
		}
		return g.xmlFailureSuppressed(domainXMLInsertion)
	case model.ArgumentGuardXMLSetNode:
		if len(g.args) < 3 || len(g.args) > 5 {
			return true
		}
		return g.xmlFailureSuppressed(domainXMLSetNode)
	case model.ArgumentGuardXMLMutation:
		if len(g.args) < 3 {
			return true
		}
		return g.xmlFailureSuppressed(domainXMLContent)
	case model.ArgumentGuardXMLGetSelector:
		if len(g.args) < 3 {
			return true
		}
		stable := true
		for _, index := range []int{0, 1, 3} {
			if index < len(g.args) && g.args[index].Parsed && (floweval.ExpressionHasStateMutation(g.args[index].Arena, g.args[index].Expression) || floweval.ExpressionHasUnsafeCall(g.args[index].Arena, g.args[index].Expression, g.callState)) {
				stable = false
				break
			}
		}
		if !stable {
			return true
		}
		document, known := g.value(0)
		if !known {
			return true
		}
		documentReady := false
		if flowir.Key(g.name) == "XML_GET" && document.Kind == flowvalue.StringValue {
			documentReady = xmlproof.ValidLiteralXMLDocument(document.Text)
		} else {
			resource, ok := floweval.ResourceStateKeyValueForProfile(contracts.BuiltinResourceXML, document, flowcertificate.KernelProofProfile(g.state))
			if !ok {
				return true
			}
			present, found := g.callState.LookupFact(flowstate.NewFactKey(resource))
			documentReady = found && present.IsConstant() && present.Min == 1 && g.ctx.FactLineage().VerifyOrigin(g.at, resource, present)
		}
		path, pathKnown := g.value(1)
		if !documentReady || !pathKnown || path.Kind != flowvalue.StringValue || !xmlproof.XMLXPathCanSelectNodes(path.Text) {
			return true
		}
		if len(g.args) > 3 {
			style, styleKnown := g.value(3)
			if !styleKnown || !style.Known() {
				return true
			}
		}
		selector, selectorKnown := g.value(2)
		return !selectorKnown || !selector.IsConstant() || selector.Min != 0
	default:
		return true
	}
}

func (g *argumentGuard) xmlFailureSuppressed(failure domainFailure) bool {
	node, name := g.node, g.name

	var outcome domainOutcome
	var ok bool
	if g.check.Site == 0 && flowir.Key(node.Command()) == flowir.Key(name) {
		outcome, ok = evidenceAt[domainOutcome](g.ctx.outcomes, g.at)
		ok = ok && outcome.arena == nil
	}
	if !ok && g.check.Site != 0 {
		outcome, ok = g.ctx.retainedXMLCall(g.at, name, g.args)
	}
	if !ok {
		outcome = g.ctx.xmlMutationPrefix(g.at, node, name, g.args, g.callState)
	}
	return !outcome.Failed() || outcome.failure&failure == 0
}
