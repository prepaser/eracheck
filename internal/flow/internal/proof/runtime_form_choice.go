package proof

import (
	"slices"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func (v runtimeFactLineageVerifier) RuntimeFactFormChoiceTransition(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if v.proof == nil || v.proof.CfgAuthority == nil || !application.FormChoiceCall(node.Command()) {
		return pklineage.RuntimeFactTransition{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	owner, authority := flowir.StatementFunctionOwner(ir), v.proof.CfgAuthority
	targets, _, ok := application.VerifyFormChoiceSet(authority, owner, ir.Statement().Text)
	if !ok || !slices.Contains(engine.TerminalGlobals(authority, owner, targets...), fact) {
		return pklineage.RuntimeFactTransition{}, false
	}
	site := application.CallSiteWitness{Source: ir.Statement().Text, Statement: ir.Statement().Text,
		Command: node.Command(), Optional: node.Command() == "TRYCALLFORM", FunctionIdentity: flowir.StatementFunctionIdentity(ir), FunctionOwner: owner,
		NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: authority}
	site.BindProfile()
	witness := pklineage.RuntimeFactCallWitness{Site: site, Fact: fact}
	for _, target := range targets {
		summary, found := v.effects[target]
		invocation := flowcall.SummaryInvocation{Target: target}
		post, certified := runtimeFactCertifiedCallPost(summary, invocation, fact)
		if !found || !flowcertificate.RuntimeFactCertifiedSummary(summary) || !certified || !post.global || post.globalElement || !runtimeFactCallPostExclusive(summary, invocation, fact, post) {
			return pklineage.RuntimeFactTransition{}, false
		}
		value := flowcertificate.KernelProofValue(post.value)
		if len(witness.ChoicePosts) != 0 && witness.Value != value {
			return pklineage.RuntimeFactTransition{}, false
		}
		witness.Value = value
		foundToken := false
		for _, token := range summary.PostTokens {
			if token.CertifiesGlobal(target, fact, value) {
				witness.ChoicePosts = append(witness.ChoicePosts, pklineage.FormChoicePost{Target: target, Post: token, Revision: summary.SourceRevision})
				foundToken = true
				break
			}
		}
		if !foundToken {
			return pklineage.RuntimeFactTransition{}, false
		}
	}
	if !pklineage.VerifyRuntimeFactCall(witness) {
		return pklineage.RuntimeFactTransition{}, false
	}
	return pklineage.RuntimeFactTransition{Node: index, Call: &witness}, true
}
